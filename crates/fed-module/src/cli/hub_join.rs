//! What follows a pairing of two computers in the terminal: each was its own
//! main computer (its own message hub) so far, and only one can stay it.
//!
//! The service's `ck hub join --stream` knows what this computer has and does
//! the join (`ck.hub.join.event/v1` in the service's `ck-json.md`). An empty
//! computer joins the other one by itself. If both have something, the person
//! decides, with the two commands printed here.

use super::computer_pair::{hub_choices, hub_conflict_lines, PairOps};
use super::*;
use std::future::Future;
use std::io;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;

/// How long this computer waits for the other one to join it before it says
/// what the person can do. The service itself waits that long for a computer
/// that is about to join.
const JOINED_BY_OTHER_WAIT: Duration = Duration::from_secs(20);

/// How long the join has after Ctrl-C to say what became of it.
const STOP_WAIT: Duration = Duration::from_secs(5);

/// The service's `ck`, where its own menu looks for it. Never the one in
/// `PATH`, which can belong to another installation.
pub(super) fn installed_ck(data: &Path) -> Option<PathBuf> {
    let name = format!("ck{}", std::env::consts::EXE_SUFFIX);
    ["cmd", "bin"]
        .into_iter()
        .map(|folder| data.join(folder).join(&name))
        .find(|path| path.is_file())
}

/// Start the join with `fingerprint` and return the lines it reports. `None` if
/// there is no `ck` to start. An older `ck` ends without a line.
pub(super) fn start(fingerprint: &str) -> Option<mpsc::Receiver<Value>> {
    let ck = installed_ck(&data_home()?.join("cortexkit"))?;
    let mut child = tokio::process::Command::from(crate::rdv_control::child_command(ck))
        .args(["hub", "join", fingerprint, "--stream", "--yes-if-empty"])
        // Without input every question counts as "Not now", so the join does
        // nothing here that needs the person's word.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut lines = BufReader::new(child.stdout.take()?).lines();
    let (sender, receiver) = mpsc::channel(16);
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(event) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if sender.send(event).await.is_err() {
                break;
            }
        }
        let _ = child.wait().await;
    });
    Some(receiver)
}

/// How the service's join ended.
#[derive(Default)]
struct Ended {
    /// The last line with a result: `done`, `stays`, `not_now`, `failed` and so on.
    result: Value,
    /// The join was confirmed, so it goes on by itself.
    confirmed: bool,
    interrupted: bool,
}

/// Settle which of the two computers just paired is the main one, or say how
/// the person can. `inventory` shows the conflict between them.
pub(super) async fn settle(
    ops: &impl PairOps,
    name: &str,
    fingerprint: &str,
    inventory: &Value,
    interrupted: impl Future<Output = ()>,
    output: &mut impl Write,
) -> io::Result<()> {
    let Some([_, switch, keep]) = hub_conflict_lines(inventory, fingerprint) else {
        return Ok(());
    };
    let choice = format!(
        "\nEach of the two computers is a main computer of its own. Keep one of them, so that what your computers share reaches both.\n{switch}\n{keep}"
    );
    tokio::pin!(interrupted);
    let ended = match ops.join(fingerprint).await {
        Some(events) => follow(events, interrupted.as_mut(), output).await?,
        None => Ended::default(),
    };
    let sentence = |member: &str| ended.result[member].as_str().unwrap_or_default();
    let goes_on =
        format!("Joining goes on by itself. `ck hub join {fingerprint}` shows how it went.");
    match ended.result["type"].as_str() {
        _ if ended.interrupted && ended.confirmed => return writeln!(output, "{goes_on}"),
        _ if ended.interrupted => return writeln!(output, "{choice}"),
        Some("done" | "stays" | "already_joined") => {
            return writeln!(output, "{}", sentence("text"));
        }
        Some("continues") => {
            return writeln!(output, "This takes longer than usual. {goes_on}");
        }
        // This computer uses the other main computer already, but the join isn't
        // finished.
        Some("not_now" | "failed") if ended.result["changed"] != false => {
            let what = match sentence("text") {
                "" => format!("{} {}", sentence("sentence"), sentence("next")),
                text => text.to_owned(),
            };
            return writeln!(output, "{what}\nTo go on, run: ck hub join {fingerprint}");
        }
        Some("failed") => writeln!(output, "{}", sentence("sentence"))?,
        Some("not_now") => {
            writeln!(output, "Checking whether {name} joins this computer…")?;
            output.flush()?;
            let main = tokio::select! {
                main = settled_main(ops, fingerprint) => main,
                () = interrupted => None,
            };
            match main {
                Some(Main::This) => {
                    // The other one can still be asking its person what comes along.
                    return writeln!(
                        output,
                        "{name} uses this computer as its main computer now. If {name} asks what comes along, answer there."
                    );
                }
                Some(Main::Other) => {
                    return writeln!(output, "{name} is the main computer now.");
                }
                None => {}
            }
        }
        // No `ck`, or an older one that can't do this.
        _ => {}
    }
    writeln!(output, "{choice}")
}

/// Print what the join does until it ends.
async fn follow(
    mut events: mpsc::Receiver<Value>,
    mut interrupted: std::pin::Pin<&mut impl Future<Output = ()>>,
    output: &mut impl Write,
) -> io::Result<Ended> {
    let mut ended = Ended::default();
    let mut last = String::new();
    let stop = tokio::time::sleep(STOP_WAIT);
    tokio::pin!(stop);
    loop {
        let event = tokio::select! {
            event = events.recv() => event,
            () = interrupted.as_mut(), if !ended.interrupted => {
                // Ctrl-C reaches the join as well. It still says how it ended.
                ended.interrupted = true;
                stop.as_mut().reset(tokio::time::Instant::now() + STOP_WAIT);
                continue;
            }
            () = &mut stop, if ended.interrupted => None,
        };
        let Some(event) = event else {
            return Ok(ended);
        };
        match event["type"].as_str() {
            Some("phase") => {
                ended.confirmed |= matches!(event["phase"].as_str(), Some("joining" | "finishing"));
                let text = event["text"].as_str().unwrap_or_default();
                if text != last {
                    text.clone_into(&mut last);
                    writeln!(output, "{text}")?;
                    output.flush()?;
                }
            }
            Some("done" | "stays" | "already_joined" | "continues" | "not_now" | "failed") => {
                ended.result = event
            }
            _ => {}
        }
    }
}

/// The main computer of the two, once they agree.
enum Main {
    This,
    Other,
}

/// Which of the two is the main computer according to one read of the
/// inventory. `None` while that is open.
///
/// The conflict between the two alone doesn't say it: it also ends when this
/// computer joins the other one, for example in the Alfonso app, and when the
/// two are unpaired.
fn main_of_the_two(inventory: &Value, fingerprint: &str) -> Option<Main> {
    let main = inventory["hub"]["fingerprint"].as_str()?;
    if main == fingerprint {
        return Some(Main::Other);
    }
    let still_paired = hub_choices(inventory)
        .iter()
        .any(|computer| computer["fingerprint"].as_str() == Some(fingerprint));
    (inventory["self"]["fingerprint"].as_str() == Some(main)
        && still_paired
        && hub_conflict_lines(inventory, fingerprint).is_none())
    .then_some(Main::This)
}

/// Wait up to [`JOINED_BY_OTHER_WAIT`] until one of the two is the main computer.
async fn settled_main(ops: &impl PairOps, fingerprint: &str) -> Option<Main> {
    let settled = async {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            // A failed read says nothing about the two computers; ask again.
            let Ok(inventory) = ops
                .call("callosum.devices_read", serde_json::json!({}))
                .await
            else {
                continue;
            };
            if let Some(main) = main_of_the_two(&inventory, fingerprint) {
                return main;
            }
        }
    };
    tokio::time::timeout(JOINED_BY_OTHER_WAIT, settled)
        .await
        .ok()
}

#[cfg(test)]
#[path = "hub_join_tests.rs"]
mod tests;
