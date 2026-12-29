//! `ck callosum keep-as-new`: keep this computer as a new one after another
//! computer of its account replaced it, through `callosum.replacement_keep`.
//! The daemon asks the service's "Verify it's you" (on a server without a
//! screen, in this command's terminal); this command asks no `yes` of its own.

use super::computer_pair::{ops_error, PairOps};
use super::*;
use std::io::{self, Write};

pub(super) fn run(args: &[OsString], _json: bool) -> Result<(), CliError> {
    no_extra_arguments(args.first())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("could not start: {error}")))?;
    runtime.block_on(async {
        let ops = super::connect_daemon().await?;
        let mut output = io::stdout().lock();
        keep_as_new_with_ops(&ops, &mut output, &mut io::stderr()).await
    })
}

async fn keep_as_new_with_ops(
    ops: &impl PairOps,
    output: &mut impl Write,
    warning: &mut impl Write,
) -> Result<(), CliError> {
    let current = ops
        .call(crate::REPLACEMENT_READ_OPERATION, serde_json::json!({}))
        .await
        .map_err(ops_error)?;
    let row = &current["replacement"];
    if row.is_null() {
        writeln!(
            output,
            "Nothing to do: Connected Devices doesn't know that this computer was replaced."
        )
        .and_then(|_| output.flush())
        .map_err(output_error)?;
        return Ok(());
    }
    let id = row["id"].as_str().ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            "Connected Devices returned no valid replacement id",
        )
    })?;
    if row["state"] == "kept" {
        return writeln!(output, "This computer is already kept as a new one.")
            .and_then(|_| output.flush())
            .map_err(output_error);
    }

    writeln!(warning, "Warning: Continuing can permanently delete Fonsos and their chats on this computer. To keep them, decline the confirmation and keep using the other computer.")
        .and_then(|()| warning.flush()).map_err(output_error)?;
    let reply = ops
        .call(
            crate::REPLACEMENT_KEEP_OPERATION,
            serde_json::json!({"id": id}),
        )
        .await
        .map_err(ops_error)?;
    if reply["replacement"]["state"] == "kept" {
        writeln!(
            output,
            "This computer is kept as a new one. If it isn't in your account any more, run ck account login --pair."
        )
        .and_then(|_| output.flush())
        .map_err(output_error)
    } else {
        Err(CliError::new(
            EXIT_FAILURE,
            "Connected Devices returned no valid answer",
        ))
    }
}

fn output_error(error: io::Error) -> CliError {
    CliError::new(EXIT_FAILURE, format!("output failed: {error}"))
}

#[cfg(test)]
#[path = "keep_as_new_tests.rs"]
mod tests;
