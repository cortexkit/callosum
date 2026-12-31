use super::{computer_pair::DaemonOps, *};
use fed_runtime::approvers::TAKE_OVER_ANSWERED_METRIC;
use std::{future::Future, io::IsTerminal, process::Stdio, time::Duration};
use subc_client_rs::CallError;
use subc_control::approver::{self, StartAnewResult};
use subc_protocol::ErrorBody;
use tokio::time::{sleep_until, timeout_at, Instant};

const WARNING: &str = "This computer gets a new identity. Every pairing on it ends, and your other devices have to be paired with it again. If you still have the vault's data from before, put that back instead.";
const APPROVERS_PENDING: &str =
    "No device can approve on this computer yet; run ck config approvers start-anew.";
/// The service restarts a module for the same reason only once in ten minutes.
const RESTART_LIMIT: Duration = Duration::from_secs(660);
/// A restart usually takes a few seconds. After this, say why it takes longer.
const SAY_THAT_IT_WAITS: Duration = Duration::from_secs(15);
const TAKE_OVER_LIMIT: Duration = Duration::from_secs(15);

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    no_extra_arguments(args.first())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(device_store_error)?;
    runtime.block_on(async {
        let ops = connect_daemon().await?;
        run_command(&ops, |line| write_stdout(format_args!("{line}\n"))).await
    })
}

trait StartOps {
    fn request(&self) -> impl Future<Output = Result<serde_json::Value, ErrorBody>>;
    fn restart_status(&self) -> impl Future<Output = RestartStatus>;
    fn start_approver_list_anew(&self) -> impl Future<Output = Result<StartAnewResult, CallError>>;
    fn terminal_ck(&self) -> Option<PathBuf>;
}

enum RestartStatus {
    Starting,
    Running { take_over_answered: Option<bool> },
}

impl StartOps for DaemonOps {
    async fn request(&self) -> Result<serde_json::Value, ErrorBody> {
        self.call_management(crate::START_ANEW_OPERATION, serde_json::json!({}))
            .await
    }

    fn terminal_ck(&self) -> Option<PathBuf> {
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return None;
        }
        hub_join::installed_ck(&data_home()?.join("cortexkit"))
    }

    async fn restart_status(&self) -> RestartStatus {
        let metrics = self
            .consumer
            .supervisor_health_probe("callosum")
            .await
            .ok()
            .filter(|health| health.status == subc_protocol::session::HealthStatus::Ok)
            .and_then(|health| health.metrics)
            .filter(|metrics| metrics.get("startup_stage").is_none());
        match metrics {
            Some(metrics) => RestartStatus::Running {
                take_over_answered: metrics[TAKE_OVER_ANSWERED_METRIC].as_bool(),
            },
            None => RestartStatus::Starting,
        }
    }

    async fn start_approver_list_anew(&self) -> Result<StartAnewResult, CallError> {
        let _waiting = verify_you::until_answered(approver::START_ANEW);
        self.consumer.approver_start_anew().await
    }
}

fn start_error(error: ErrorBody) -> CliError {
    let message = match error.code.as_str() {
        "fed_start_anew_not_needed"
        | "fed_start_anew_busy"
        | "fed_start_anew_save_failed"
        | "fed_start_anew_vault_upgrade_required"
        | "fed_start_anew_vault_unavailable"
        | "module_secret_version_conflict"
        | "module_secret_limit"
        | "module_secret_protected"
        | "approval_declined"
        | "approval_unavailable"
        | "fed_not_authorized" => error.message,
        _ => refusal_text(&error.code, &error.message),
    };
    CliError::new(EXIT_FAILURE, message)
}

fn expected_version(error: &ErrorBody) -> Option<u64> {
    if error.code != "approval_unavailable" {
        return None;
    }
    error.detail.as_ref()?.get("expected_version")?.as_u64()
}

async fn set_aside_at_terminal(ck: PathBuf, version: u64, message: &str) -> Result<(), CliError> {
    let output = tokio::process::Command::from(crate::rdv_control::child_command(ck))
        .args([
            "auth",
            "module-secret",
            "set-aside",
            "--module",
            "callosum",
            "--name",
            "identity",
            "--expected-version",
            &version.to_string(),
            "--json",
        ])
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|_| CliError::new(EXIT_FAILURE, message))?;
    let body = serde_json::from_slice::<Value>(&output.stdout).ok();
    if output.status.success()
        && body
            .as_ref()
            .and_then(|body| body.get("set_aside"))
            .and_then(Value::as_str)
            .and_then(|name| name.strip_prefix("identity.before-"))
            .is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
            })
    {
        return Ok(());
    }
    let refusal = body.as_ref().and_then(|body| {
        let error = body.get("error")?;
        error.get("class")?.as_str()?;
        error.get("code")?.as_str()
    });
    let explanation = match (output.status.code(), refusal) {
        (Some(7), Some("approval_declined")) => "You didn't approve starting over.".to_owned(),
        (Some(1), Some("module_secret_version_conflict")) => {
            "This computer's identity changed. Try again.".to_owned()
        }
        (Some(1), Some("module_secret_protected")) => {
            "The Credential Vault couldn't set this computer's identity aside.".to_owned()
        }
        (Some(code), None) if code != 0 => {
            format!("{message} Update the Credential Vault, then try again.")
        }
        _ => message.to_owned(),
    };
    Err(CliError::new(EXIT_FAILURE, explanation))
}

async fn wait_for_restart(
    ops: &impl StartOps,
    mut print: impl FnMut(&str) -> Result<(), CliError>,
) -> Result<bool, CliError> {
    let started = Instant::now();
    let restart_deadline = started + RESTART_LIMIT;
    let mut said = false;
    let mut take_over_deadline = None;
    loop {
        let deadline = take_over_deadline.unwrap_or(restart_deadline);
        if Instant::now() >= deadline {
            break;
        }
        if !said && take_over_deadline.is_none() && started.elapsed() >= SAY_THAT_IT_WAITS {
            said = true;
            print("Connected Devices is still restarting. This can take up to ten minutes if it restarted a short time ago.")?;
        }
        match timeout_at(deadline, ops.restart_status()).await {
            Ok(RestartStatus::Running {
                take_over_answered: Some(true),
            }) => return Ok(true),
            Ok(RestartStatus::Running {
                take_over_answered: None,
            }) => return Ok(false),
            Ok(RestartStatus::Running {
                take_over_answered: Some(false),
            }) => {
                take_over_deadline
                    .get_or_insert_with(|| restart_deadline.min(Instant::now() + TAKE_OVER_LIMIT));
            }
            Ok(RestartStatus::Starting) => {}
            Err(_) => break,
        }
        let deadline = take_over_deadline.unwrap_or(restart_deadline);
        sleep_until(deadline.min(Instant::now() + Duration::from_secs(1))).await;
    }
    if take_over_deadline.is_some() {
        // The computer started, but the service may not know about the new identity yet.
        return Ok(false);
    }
    Err(CliError::new(
        EXIT_FAILURE,
        "This computer hasn't finished starting. Run ck health callosum to check.",
    ))
}

async fn run_command(
    ops: &impl StartOps,
    mut print: impl FnMut(&str) -> Result<(), CliError>,
) -> Result<(), CliError> {
    // Before the question comes, because the question has no room for the way back.
    print(WARNING)?;
    let reply = match ops.request().await {
        Ok(reply) => reply,
        Err(error) => {
            let Some((version, ck)) =
                expected_version(&error).and_then(|version| Some((version, ops.terminal_ck()?)))
            else {
                return Err(start_error(error));
            };
            set_aside_at_terminal(ck, version, &error.message).await?;
            print("The identity was put aside. One more confirmation follows.")?;
            ops.request().await.map_err(start_error)?
        }
    };
    let kept = reply["kept_in"]
        .as_str()
        .filter(|kept| !kept.is_empty())
        .filter(|_| reply["state"] == "starting_anew")
        .ok_or_else(|| {
            CliError::new(EXIT_FAILURE, "Couldn't tell where the old files are kept.")
        })?;
    print(&format!("The old files will be kept in {kept}."))?;
    print("To go back, stop Connected Devices, put those files back, and restore the old vault. Use ck auth module-secret put-back --module callosum --name identity.before-<n> if the vault put your old identity aside.")?;
    if reply["restart_needed"] == true {
        return print("Run ck module restart callosum to finish starting over.");
    }
    let take_over_answered = wait_for_restart(ops, &mut print).await?;
    match ops.start_approver_list_anew().await {
        Ok(StartAnewResult::StartedAnew) => {}
        Ok(StartAnewResult::NothingToDo) if take_over_answered => {}
        Err(error) if error.code() == Some("unknown_control_op") => {}
        _ => print(APPROVERS_PENDING)?,
    }
    print("Sign in with ck account login --pair.")?;
    print("Pair your devices again with ck callosum pair --computer <name> or ck callosum pair --qr --class phone.")?;
    print("A computer that was paired with this one before asks whether the new pairing takes the old one's place. If its Connected Devices is older than 0.1.17, first remove the old pairing there with ck callosum unpair <name>.")?;
    // The account links the old entry with the account key, which this computer keeps
    // using. Removing the entry takes the key along, so nobody may be sent there.
    print("Your account still lists this computer's old entry. Leave it there: removing it can sign this computer out of your account.")
}

#[cfg(test)]
#[path = "start_anew_tests.rs"]
mod tests;
