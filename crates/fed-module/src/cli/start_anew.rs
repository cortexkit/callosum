use super::{computer_pair::DaemonOps, *};
use std::{future::Future, time::Duration};

const WARNING: &str = "This computer gets a new identity. Every pairing on it ends, and your other devices have to be paired with it again. If you still have the vault's data from before, put that back instead.";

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
    fn request(&self) -> impl Future<Output = Result<serde_json::Value, CliError>>;
    fn healthy(&self) -> impl Future<Output = bool>;
}

impl StartOps for DaemonOps {
    async fn request(&self) -> Result<serde_json::Value, CliError> {
        self.call_management(crate::START_ANEW_OPERATION, serde_json::json!({}))
            .await
            .map_err(|error| match error.code.as_str() {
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
                | "fed_not_authorized" => CliError::new(EXIT_FAILURE, error.message),
                _ => CliError::new(EXIT_FAILURE, refusal_text(&error.code, &error.message)),
            })
    }

    async fn healthy(&self) -> bool {
        self.consumer
            .supervisor_health_probe("callosum")
            .await
            .is_ok_and(|health| {
                health.status == subc_protocol::session::HealthStatus::Ok
                    && health
                        .metrics
                        .is_some_and(|metrics| metrics.get("startup_stage").is_none())
            })
    }
}

async fn run_command(
    ops: &impl StartOps,
    mut print: impl FnMut(&str) -> Result<(), CliError>,
) -> Result<(), CliError> {
    print(WARNING)?;
    let reply = ops.request().await?;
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
    if tokio::time::timeout(Duration::from_secs(120), async {
        while !ops.healthy().await {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .is_err()
    {
        return Err(CliError::new(
            EXIT_FAILURE,
            "This computer hasn't finished starting. Run ck health callosum to check.",
        ));
    }
    print("Sign in with ck account login --pair.")?;
    print("Pair your devices again with ck callosum pair --computer <name> or ck callosum pair --qr --class phone.")?;
    // The account links the old entry with the account key, which this computer keeps
    // using. Removing the entry takes the key along, so nobody may be sent there.
    print("Your account still lists this computer's old entry. Leave it there: removing it can sign this computer out of your account.")
}

#[cfg(test)]
#[path = "start_anew_tests.rs"]
mod tests;
