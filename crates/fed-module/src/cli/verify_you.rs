//! "Verify it's you" for the commands of this program.
//!
//! On a Linux computer without a screen, the question appears in the terminal of
//! the command that caused it, and the person types the account's password there
//! (see [`subc_client_rs::terminal_confirm`]). While the question can be open, a
//! command must neither read the terminal nor print. [`prepare`] gets the
//! terminal ready before a command connects, and [`until_answered`] ends the
//! question as soon as the answer is there, before anything is printed.
//!
//! [`before_a_code`] asks the CortexKit service whether the question can be asked
//! at all, before a person compares codes for nothing.

use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use subc_client_rs::terminal_confirm::{self, TerminalConfirm};
use subc_control::operator_prompt::{OperatorPrompt, OperatorPromptState};

use super::*;

/// The operations that ask the person. Some do so only for a change that gives
/// more access; [`may_ask`] knows which commands send such a change.
const ASKING: &[&str] = &[
    crate::HUB_SET_OPERATION,
    crate::runtime::hub_leave::LEAVE,
    crate::PAIRING_COMPUTER_CONFIRM_OPERATION,
    crate::runtime::computer_add::CONFIRM,
    crate::PAIRING_QR_CONFIRM_OPERATION,
    crate::REMOTE_PAIRING_CONFIRM_OPERATION,
    crate::REMOTE_PAIRING_PERMISSION_SET_OPERATION,
    crate::INTRODUCE_OPERATION,
    crate::SHARING_SET_OPERATION,
    crate::VAULT_HOLD_CLEAR_OPERATION,
    crate::SHARED_PERMISSIONS_USE_OPERATION,
    crate::REPLACEMENT_KEEP_OPERATION,
    // Connected Devices asks here if there is no identity item; otherwise the vault asks.
    crate::START_ANEW_OPERATION,
    subc_control::approver::START_ANEW,
    crate::device_approvals::ANSWER,
    crate::secret_ops::REMOVAL_CANCEL,
    crate::pair_join::ACCEPT_NEW_KEY,
    crate::new_computer_join::START,
    crate::pair_join::join_leave::LEAVE,
    crate::remote_pairing_batch::BATCH_OPEN,
    crate::trust_management::EXPOSE_EDIT,
    crate::trust_management::SET_CLASS,
    crate::trust_management::SET_PROFILE,
    crate::trust_management::SET_FUTURE_PROFILE,
];

/// Whether this command line can end in "Verify it's you". Commands that only
/// read, or that only take access away, never do.
fn may_ask(args: &[OsString]) -> bool {
    let word = |i: usize| args.get(i).and_then(|arg| arg.to_str()).unwrap_or("");
    match (word(0), word(1)) {
        ("use-shared-permissions", _) => {
            use_shared_permissions_args(&args[1..]).is_ok_and(|parsed| !parsed.check)
        }
        ("pair" | "introduce" | "keep-as-new" | "start-anew", _)
        | ("remote-pair", "add" | "add-all")
        | ("vault-hold", "clear")
        | ("hub", "set" | "clear")
        | ("peer", "set-profile")
        | ("expose", "add")
        | ("roster", "set-class")
        | ("devices", "approve" | "removal-cancel")
        | ("computer-add", "confirm")
        | ("join", "accept-new-key" | "new-start" | "leave") => true,
        ("remote-pair", "allow") => word(3) != "--off",
        ("remote-pair", "set-profile") => args.iter().any(|arg| arg == "--profile"),
        ("devices", "remove") => args.iter().any(|arg| arg == "--removal"),
        ("devices", "cancel") => !matches!(word(2), "" | "join"),
        ("share", _) => word(3) == "on",
        _ => false,
    }
}

/// The terminal of this process. There is one, so its state is global.
struct Terminal {
    /// This command may ask, so a request gets the terminal ready again if an
    /// earlier answer ended it.
    may_ask: bool,
    ready: Option<TerminalConfirm>,
}

static TERMINAL: Mutex<Terminal> = Mutex::new(Terminal {
    may_ask: false,
    ready: None,
});

fn terminal() -> MutexGuard<'static, Terminal> {
    TERMINAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Run a command, with its terminal ready if it can ask. The commands connect to
/// the service while they run, so the terminal is ready before that. Call it on
/// the main thread: the program that asks in the terminal ends together with the
/// thread that started it.
pub(super) fn with_terminal<T>(args: &[OsString], run: impl FnOnce() -> T) -> T {
    with_terminal_from(args, prepare, run)
}

fn with_terminal_from<T>(args: &[OsString], prepare: impl FnOnce(), run: impl FnOnce() -> T) -> T {
    if may_ask(args) {
        prepare();
    }
    let result = run();
    // The caller prints an error next.
    finish();
    result
}

fn prepare() {
    *terminal() = Terminal {
        may_ask: true,
        ready: Some(terminal_confirm::enable()),
    };
}

/// The question is over, or nobody waits for its answer any more. The terminal
/// shows typing again.
pub(super) fn finish() {
    drop(terminal().ready.take());
}

/// Ends the question when it is dropped, if the request could ask one.
#[must_use = "the question ends when this value is dropped"]
pub(super) struct Answered(bool);

impl Drop for Answered {
    fn drop(&mut self) {
        if self.0 {
            finish();
        }
    }
}

/// Hold this while a request to `operation` waits for its reply. If the operation
/// can ask, the terminal is ready until the value is dropped. That also covers a
/// request that is given up.
pub(super) fn until_answered(operation: &str) -> Answered {
    let asks = ASKING.contains(&operation);
    let mut terminal = terminal();
    if asks && terminal.may_ask && terminal.ready.is_none() {
        terminal.ready = Some(terminal_confirm::enable());
    }
    Answered(asks)
}

/// How long to wait for the service to say whether it can ask. It answers within
/// about a second. Without an answer the command goes on.
const DESCRIBE_LIMIT: Duration = Duration::from_secs(5);

const ANOTHER_DEVICE_CAN_APPROVE: &str = "You can also approve on a paired phone or in Alfonso.";

/// Call this before a command shows a code or opens a pairing window. If the
/// service says that it can't ask whether it's the person, and no paired device
/// could approve instead, this shows the service's reason and ends the command
/// with `exit_code`.
///
/// Whatever isn't known never stops the command: the confirmation itself still
/// decides.
pub(super) async fn before_a_code(
    ops: &computer_pair::DaemonOps,
    exit_code: u8,
    output: &mut impl Write,
) -> Result<(), CliError> {
    check(
        service_prompt(ops),
        paired_device_can_approve,
        exit_code,
        output,
    )
    .await
}

/// What the service says about asking on this computer. `None` if it's too old
/// to say, or if it can't be read.
pub(super) async fn service_prompt(ops: &computer_pair::DaemonOps) -> Option<OperatorPrompt> {
    ops.consumer
        .server_describe()
        .await
        .ok()
        .and_then(|service| service.operator_prompt)
}

/// Whether a paired device could approve instead of this computer. `None` if the
/// store can't be read.
pub(super) fn paired_device_can_approve() -> Option<bool> {
    crate::store::presence_cli_device_can_approve(&daemon_store_path(None)?).ok()
}

/// [`before_a_code`] with its two sources passed in.
pub(super) async fn check(
    prompt: impl Future<Output = Option<OperatorPrompt>>,
    another_device: impl FnOnce() -> Option<bool>,
    exit_code: u8,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let Ok(Some(prompt)) = tokio::time::timeout(DESCRIBE_LIMIT, prompt).await else {
        return Ok(());
    };
    let (go_on, hint) = match prompt.state {
        OperatorPromptState::Ready => return Ok(()),
        OperatorPromptState::SetupRequired
        | OperatorPromptState::PasswordMissing
        | OperatorPromptState::NotPossible => match another_device() {
            Some(true) => (true, Some(ANOTHER_DEVICE_CAN_APPROVE)),
            Some(false) => (false, None),
            None => (true, None),
        },
        _ => (true, None),
    };
    for line in std::iter::once(prompt.message.as_str()).chain(hint) {
        writeln!(output, "{line}")
            .map_err(|error| CliError::new(EXIT_FAILURE, format!("output failed: {error}")))?;
    }
    output.flush().map_err(super::output_error)?;
    if go_on {
        Ok(())
    } else {
        // The reason is printed above, where the same refusal is printed after
        // the codes were compared.
        Err(CliError::new(exit_code, ""))
    }
}

#[cfg(test)]
#[path = "verify_you_tests.rs"]
mod tests;
