use super::*;
use crate::trust_confirmation as confirmation;
use std::io::{self, IsTerminal};
use subc_control::operator_prompt::OperatorPrompt;

const CONSUMED: &str = "A device used this code but wasn't added. If your phone couldn't connect, someone may have photographed the code.";

/// How the phone gets here once it has the code. A person whose phone can't
/// connect needs this most, so it stands beside the code.
const REACH: &str = "The phone connects directly if it can reach this computer, and otherwise through your account. For that, this computer must be online in your account.";

/// What the window is for: pairing a new phone, simulator or app under a class
/// and optional group, or recording a release-build proof for a paired phone.
enum Purpose {
    Pair {
        class: String,
        group: Option<String>,
    },
    Attest {
        fingerprint: String,
    },
}

const USAGE: &str =
    "use pair --qr --class <phone|sim|app> [--group <group>], or pair --qr --attest <fingerprint>";

fn parse(args: &[OsString]) -> Result<Purpose, CliError> {
    reject_edit_store(args)?;
    let (mut qr, mut class, mut group) = (false, None, None);
    let mut attest = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--qr" if !qr => {
                qr = true;
                i += 1;
            }
            "--class" => class = Some(parse_string_flag(args, &mut i, "--class")?),
            "--group" | "--expose-profile" => {
                group = Some(parse_string_flag(args, &mut i, "--group")?)
            }
            "--attest" => attest = Some(parse_string_flag(args, &mut i, "--attest")?),
            other => {
                return Err(CliError::usage(format!(
                    "unexpected QR pairing argument {other:?}; {USAGE}"
                )))
            }
        }
    }
    if !qr {
        return Err(CliError::usage(USAGE));
    }
    if let Some(fingerprint) = attest {
        // An attest-only window keeps the phone's class and group as they
        // are, so neither may be chosen here.
        if class.is_some() || group.is_some() {
            return Err(CliError::usage(
                "--attest records a proof for a paired phone and can't be combined with --class or a permission group",
            ));
        }
        let fingerprint = fingerprint.to_ascii_lowercase();
        if fingerprint.len() != 32 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CliError::usage(
                "--attest takes a device fingerprint of 32 hex digits",
            ));
        }
        return Ok(Purpose::Attest { fingerprint });
    }
    let class = require_flag(class, "--class")?;
    if !matches!(class.as_str(), "phone" | "sim" | "app") {
        return Err(CliError::usage(USAGE));
    }
    Ok(Purpose::Pair { class, group })
}

fn failure(error: impl std::fmt::Display) -> CliError {
    CliError::new(EXIT_FAILURE, format!("QR pairing: {error}"))
}

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    let purpose = parse(args)?;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(CliError::usage("QR pairing requires a terminal"));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failure)?;
    runtime.block_on(run_daemon(purpose))
}

/// Light modules surrounding the code on every side, in modules. A phone
/// camera needs this calm margin to find the code's edges.
const QR_QUIET_ZONE: usize = 4;

/// The code as coloured text when ANSI escapes will render, and as plain
/// half-blocks otherwise: escapes would corrupt piped or filed output, and
/// the classic Windows console only understands them after virtual terminal
/// processing is turned on.
fn render_qr(code: &qrcode::QrCode) -> String {
    if ansi_colours_available() {
        render_qr_coloured(code)
    } else {
        render_qr_plain(code)
    }
}

/// Whether ANSI colour escapes will render on stdout. Pipes and files never
/// take escapes; on Windows the console takes them only after virtual
/// terminal processing is enabled for it.
fn ansi_colours_available() -> bool {
    #[cfg(windows)]
    {
        io::stdout().is_terminal() && winnet::enable_virtual_terminal_processing().is_ok()
    }
    #[cfg(not(windows))]
    {
        io::stdout().is_terminal()
    }
}

/// The code as plain half-blocks in the terminal's own colours, for pipes,
/// files and consoles without ANSI support.
fn render_qr_plain(code: &qrcode::QrCode) -> String {
    code.render::<qrcode::render::unicode::Dense1x2>()
        .quiet_zone(true)
        .build()
}

/// The code in explicit black and white, two module rows per text row. Each
/// text cell is an upper half block whose foreground paints the top module
/// and whose background paints the bottom one; the background fills the
/// cell's full height, including the line gap, so rows touch instead of
/// showing dark stripes. Every line drops all attributes at its end, so the
/// prompt and later output keep the terminal's own colours.
fn render_qr_coloured(code: &qrcode::QrCode) -> String {
    render_qr_matrix(code.width(), |x, y| {
        matches!(code[(x, y)], qrcode::Color::Dark)
    })
}

/// The module grid as coloured text: `is_dark` names the dark modules of a
/// `width`-square grid, and the result wraps the grid in a light quiet zone.
fn render_qr_matrix(width: usize, is_dark: impl Fn(usize, usize) -> bool) -> String {
    let padded = width + 2 * QR_QUIET_ZONE;
    // Inside the quiet zone, or past the grid on the final half row of an
    // odd-height picture, a cell is light.
    let dark_at = |x: usize, y: usize| {
        x >= QR_QUIET_ZONE
            && y >= QR_QUIET_ZONE
            && x < QR_QUIET_ZONE + width
            && y < QR_QUIET_ZONE + width
            && is_dark(x - QR_QUIET_ZONE, y - QR_QUIET_ZONE)
    };
    let mut out = String::new();
    for top in (0..padded).step_by(2) {
        for x in 0..padded {
            let cell = match (dark_at(x, top), dark_at(x, top + 1)) {
                (true, true) => "\x1b[30;40m▀",
                (true, false) => "\x1b[30;47m▀",
                (false, true) => "\x1b[37;40m▀",
                (false, false) => "\x1b[37;47m▀",
            };
            out.push_str(cell);
        }
        out.push_str("\x1b[0m");
        if top + 2 < padded {
            out.push('\n');
        }
    }
    out
}

async fn run_daemon(purpose: Purpose) -> Result<(), CliError> {
    let ops = connect_daemon().await?;
    let (params, success) = match purpose {
        Purpose::Pair {
            class,
            group: Some(group),
        } => (
            serde_json::json!({"class": class, "expose_profile": group}),
            "Confirmed.",
        ),
        Purpose::Pair { class, group: None } => {
            let success = if class == "sim" {
                "Confirmed. No actions are shared with the simulator."
            } else {
                "Confirmed. The device gets the actions its modules declare."
            };
            (serde_json::json!({"class": class}), success)
        }
        Purpose::Attest { fingerprint } => {
            (serde_json::json!({"attest": fingerprint}), "Confirmed.")
        }
    };
    let opened = open_window(
        verify_you::service_prompt(&ops),
        verify_you::paired_device_can_approve,
        || ops.call_management(crate::PAIRING_QR_OPEN_OPERATION, params),
        &mut io::stdout(),
    )
    .await?;
    let id = opened.window_id;
    let mut watch = ops
        .subscribe_management(
            crate::PAIRING_QR_WATCH_OPERATION,
            serde_json::json!({"window_id": id}),
        )
        .await
        .map_err(|error| failure(error.message))?;
    // A device can claim the window just before the QR expires and still has
    // its two-minute confirmation window. Watch notices carry the actual end.
    let remaining = std::time::Duration::from_millis(
        opened
            .expires_at_ms
            .saturating_sub(unix_now_ms())
            .saturating_add(crate::store::QR_PENDING_MS),
    );
    let watch_until_end = tokio::time::timeout(remaining, async {
        while let Some(event) = watch.events().recv().await {
            let notice: Value = serde_json::from_slice(&event).map_err(failure)?;
            match notice["state"].as_str() {
                Some("open") => {}
                Some("foreign_attempt") => eprintln!("{}", CONSUMED),
                Some("claimed") => {
                    println!("{}", claimed_line(&notice));
                    if let Some(line) = already_paired_line(&notice) {
                        println!("{line}");
                    }
                    return answer_claim(
                        watch.events(),
                        read_operator_line,
                        |words| {
                            confirm_management(
                                &ops,
                                crate::PAIRING_QR_CONFIRM_OPERATION,
                                serde_json::json!({"window_id": id, "words": words}),
                            )
                        },
                        &mut io::stdout(),
                    )
                    .await;
                }
                Some("granted") => return Ok(None),
                Some("expired" | "declined") => {
                    return Err(failure("window ended; no change made"))
                }
                _ => return Err(failure("unexpected watch response")),
            }
        }
        Err(failure("pairing watch ended"))
    });
    tokio::pin!(watch_until_end);
    let proof = tokio::select! {
        result = &mut watch_until_end => {
            match result.unwrap_or_else(|_| Err(failure("window expired"))) {
                Ok(proof) => proof,
                Err(error) => {
                    // A window that has ended refuses this. One that is still
                    // pending would keep the phone waiting for nothing.
                    let _ = cancel_window(id, |method, params| ops.call_management(method, params)).await;
                    return Err(error);
                }
            }
        }
        signal = tokio::signal::ctrl_c() => {
            signal.map_err(|error| failure(format!("could not listen for Ctrl-C: {error}")))?;
            // Leaving the process without cancelling would leave the code valid
            // until its deadline, so end the window on the daemon first. Ctrl-C
            // works at every step here, including while typing words or while a
            // confirmation prompt is open (cancel withdraws that prompt).
            let cancelled = cancel_window(id, |method, params| {
                ops.call_management(method, params)
            })
            .await;
            // The request that asked may still wait for its reply, and until
            // then the question would stay on the terminal.
            verify_you::finish();
            if cancelled? {
                println!("\nCancelled. No device was paired.");
            } else {
                return Err(failure("window already ended"));
            }
            return Ok(());
        }
    };
    println!("{success}");
    if let Some(proof) = proof {
        println!("{proof}");
    }
    Ok(())
}

/// Which device scanned the code, and how it reached this computer.
fn claimed_line(notice: &Value) -> String {
    let name = notice["device_name"]
        .as_str()
        .unwrap_or("(no name from the registry)");
    match notice["source_addr"].as_str() {
        Some(crate::qr_pairing::RELAY_SOURCE) => {
            format!("Device: {name}, connected through your account")
        }
        address => format!("Device: {name} at {}", address.unwrap_or("unknown address")),
    }
}

/// What the person should know before typing the words for a device that is
/// paired here already.
fn already_paired_line(notice: &Value) -> Option<String> {
    (notice["already_paired"] == true).then(|| {
        let name = notice["device_name"].as_str().unwrap_or_default();
        let name = if name.trim().is_empty() {
            "This device"
        } else {
            name
        };
        format!("{name} is already paired here. Pairing it again starts afresh: what you had changed about its access is forgotten.")
    })
}

/// What to say when the words were right and still nothing was granted. The
/// reasons are those of `callosum.pairing_qr_confirm`.
fn refused_sentence(reason: &str) -> &'static str {
    match reason {
        "device_not_available" => "The words were right, but the device isn't in your account any more, or its trust was ended here while you were pairing it. No change made. If it belongs to you, check that it's signed in to your account, and run the command again for a new code.",
        "device_changed" => "The words were right, but the device changed here or in your account while you were pairing it. No change made. Run the command again for a new code.",
        "paired_otherwise" => "The words were right, but the device is already paired here in another way, for example as a computer. No change made. To pair it by code, unpair it first with ck callosum unpair <name>, and run the command again for a new code.",
        "not_a_verified_phone" => "The words were right, but the device isn't a verified phone here any more. No change made. Pair it again with ck callosum pair --qr --class phone.",
        "no_proof" => "The words were right, but no valid proof of a release build came from the phone. No change made. Run the command again for a new code.",
        _ => "The words were right, but the device couldn't be paired. No change made. Run the command again for a new code.",
    }
}

/// Open the window and show its code, unless the confirmation at the end can't
/// be asked of anyone. `prompt` and `another_device` are what
/// [`verify_you::check`] needs to know.
async fn open_window<O, OF>(
    prompt: impl std::future::Future<Output = Option<OperatorPrompt>>,
    another_device: impl FnOnce() -> Option<bool>,
    open: O,
    output: &mut impl Write,
) -> Result<OpenedWindow, CliError>
where
    O: FnOnce() -> OF,
    OF: std::future::Future<Output = Result<Value, subc_protocol::ErrorBody>>,
{
    verify_you::check(prompt, another_device, EXIT_FAILURE, output).await?;
    let opened = open().await.map_err(|error| failure(error.message))?;
    let opened: OpenedWindow = serde_json::from_value(opened).map_err(failure)?;
    let text = &opened.qr_payload;
    let qr = qrcode::QrCode::new(text.as_bytes()).map_err(failure)?;
    let picture = render_qr(&qr);
    writeln!(output, "Scan on your phone, or paste the text below on that device. This code expires in five minutes.\n{picture}\n{text}\n{REACH}")
        .map_err(failure)?;
    Ok(opened)
}

/// Ask for the four words of the device that scanned the code, until the
/// window is settled. A confirmation that failed on this computer leaves the
/// window pending, so the person can answer again without a second scan, unless
/// nobody answered the question on this computer.
/// Returns what to say about an Android phone's proof, if there is any.
async fn answer_claim<R, RF, C, CF>(
    events: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    read_line: R,
    confirm: C,
    output: &mut impl Write,
) -> Result<Option<&'static str>, CliError>
where
    R: Fn() -> RF,
    RF: std::future::Future<Output = io::Result<String>>,
    C: Fn(String) -> CF,
    CF: std::future::Future<Output = Result<Result<Value, subc_protocol::ErrorBody>, CliError>>,
{
    let mut question = "Type the four words shown on the device (blank to decline): ";
    loop {
        write!(output, "{question}").map_err(failure)?;
        output.flush().map_err(failure)?;
        let words = read_line();
        tokio::pin!(words);
        let words = loop {
            tokio::select! {
                answer = &mut words => break answer.map_err(failure)?,
                event = events.recv() => {
                    let event = event.ok_or_else(|| failure("pairing watch ended"))?;
                    let notice: Value = serde_json::from_slice(&event).map_err(failure)?;
                    match notice["state"].as_str() {
                        Some("foreign_attempt") => eprintln!("{CONSUMED}"),
                        Some("granted") => return Ok(None),
                        Some("expired" | "declined") => return Err(failure("window ended; no change made")),
                        _ => return Err(failure("unexpected watch response")),
                    }
                }
            }
        };
        let refusal = match confirm(words.trim().to_owned()).await? {
            Ok(reply) => {
                let proof = crate::android_proof::wording::sentence(&reply["proof"]);
                return match (reply["result"].as_str(), proof) {
                    (Some("granted"), proof) => Ok(proof),
                    // The words were right: the phone's proof was refused.
                    (Some("mismatch"), Some(proof)) => Err(CliError::new(EXIT_FAILURE, proof)),
                    (Some("mismatch"), None) => Err(match reply["reason"].as_str() {
                        Some(reason) => CliError::new(EXIT_FAILURE, refused_sentence(reason)),
                        None => {
                            failure("words did not match or pairing was declined; no change made")
                        }
                    }),
                    _ => Err(failure("unexpected confirmation response")),
                };
            }
            Err(refusal) => refusal,
        };
        // An unanswered question can still be on the terminal, and it would take
        // the words that the person types next. It goes away when we end.
        let reason = refusal
            .detail
            .as_ref()
            .and_then(|detail| detail["reason"].as_str());
        if matches!(reason, Some("timed_out" | "connection_lost")) {
            return Err(CliError::new(
                EXIT_FAILURE,
                refusal.message.replace(
                    crate::pairing_qr::SCAN_STAYS_VALID,
                    "This pairing has ended; run the command again for a new code.",
                ),
            ));
        }
        if !matches!(
            refusal.code.as_str(),
            confirmation::REFUSED | confirmation::BACKOFF
        ) {
            return Err(CliError::new(
                EXIT_FAILURE,
                refusal_text(&refusal.code, &refusal.message),
            ));
        }
        writeln!(output, "{}", refusal.message).map_err(failure)?;
        question = "To try again, type the four words again (blank to decline): ";
    }
}

/// Call `callosum.pairing_qr_cancel` for window `id`. Returns `true`
/// when this call cancelled the window and `false` when it had already ended
/// (`fed_pairing_not_pending`). Bounded so Ctrl-C cannot hang on a stuck daemon.
async fn cancel_window<F, Fut>(id: i64, call: F) -> Result<bool, CliError>
where
    F: FnOnce(&'static str, Value) -> Fut,
    Fut: std::future::Future<Output = Result<Value, subc_protocol::ErrorBody>>,
{
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        call(
            crate::PAIRING_QR_CANCEL_OPERATION,
            serde_json::json!({"window_id": id}),
        ),
    )
    .await
    .map_err(|_| failure("cancelling the window timed out"))?;
    match reply {
        Ok(reply) if reply["result"].as_str() == Some("cancelled") => Ok(true),
        Ok(_) => Err(failure("unexpected cancel response")),
        Err(error) if error.code == "fed_pairing_not_pending" => Ok(false),
        Err(error) => Err(failure(refusal_text(&error.code, &error.message))),
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct OpenedWindow {
    pub window_id: i64,
    pub qr_payload: String,
    pub expires_at_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use subc_client_rs::{HandlerOutcome, OperatorConfirmError};

    fn refusal(error: OperatorConfirmError) -> subc_protocol::ErrorBody {
        let HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } = confirmation::refused(&error, crate::pairing_qr::SCAN_STAYS_VALID)
        else {
            panic!("a refusal without a reason")
        };
        let mut body = subc_protocol::ErrorBody::new(code, message);
        body.detail = Some(detail);
        body
    }

    /// Starts `pair --qr` against a service that says `reply` about itself, on a
    /// computer without another device that could approve. Returns the result,
    /// the terminal's text and the number of windows opened.
    async fn open_with(reply: &str) -> (Result<OpenedWindow, CliError>, String, usize) {
        let reply: subc_control::operator_prompt::ServerDescribeReply =
            serde_json::from_str(reply).unwrap();
        let opened = std::cell::Cell::new(0);
        let mut output = Vec::new();
        let result = open_window(
            std::future::ready(reply.operator_prompt),
            || Some(false),
            || {
                opened.set(opened.get() + 1);
                std::future::ready(Ok(serde_json::json!({
                    "window_id": 7, "qr_payload": "the-code", "expires_at_ms": 1
                })))
            },
            &mut output,
        )
        .await;
        (result, String::from_utf8(output).unwrap(), opened.get())
    }

    #[tokio::test]
    async fn no_window_opens_and_no_code_shows_if_nobody_can_confirm_it() {
        let (result, output, opened) = open_with(include_str!(
            "../../tests/fixtures/server-describe-operator-prompt-v1/setup-required.json"
        ))
        .await;
        assert_eq!(result.err().unwrap().exit_code, EXIT_FAILURE);
        assert_eq!(opened, 0);
        assert_eq!(
            output,
            "CortexKit can't ask whether it's you yet. Set it up with `ck setup operator-prompt`. It needs your administrator password once.\n"
        );
    }

    #[tokio::test]
    async fn a_service_that_does_not_say_whether_it_can_ask_gets_a_window() {
        let (result, output, opened) = open_with(include_str!(
            "../../tests/fixtures/server-describe-operator-prompt-v1/legacy.json"
        ))
        .await;
        assert_eq!(result.unwrap().window_id, 7);
        assert_eq!(opened, 1);
        assert!(output.starts_with("Scan on your phone"), "{output}");
        assert!(
            output.ends_with(&format!("the-code\n{REACH}\n")),
            "{output}"
        );
    }

    #[test]
    fn the_claimed_device_is_shown_with_its_address_or_the_account() {
        let notice = |name, source| serde_json::json!({"device_name": name, "source_addr": source});
        for (name, source, line) in [
            (Some("Phone"), "192.0.2.8", "Device: Phone at 192.0.2.8"),
            (
                Some("Phone"),
                "relay",
                "Device: Phone, connected through your account",
            ),
            (
                None,
                "relay",
                "Device: (no name from the registry), connected through your account",
            ),
        ] {
            assert_eq!(claimed_line(&notice(name, source)), line);
        }
    }

    #[test]
    fn a_paired_device_is_announced_before_the_words() {
        let notice = |name, paired| serde_json::json!({"state": "claimed", "device_name": name, "already_paired": paired});
        const REST: &str = "is already paired here. Pairing it again starts afresh: what you had changed about its access is forgotten.";
        for (name, shown) in [
            (Some("Phone"), "Phone"),
            (Some(" "), "This device"),
            (None, "This device"),
        ] {
            assert_eq!(
                already_paired_line(&notice(name, true)).unwrap(),
                format!("{shown} {REST}")
            );
            assert_eq!(already_paired_line(&notice(name, false)), None);
        }
        assert_eq!(
            already_paired_line(&serde_json::json!({"state": "claimed", "device_name": "Phone"})),
            None
        );
    }

    /// Right words that granted nothing are never called wrong.
    #[tokio::test]
    async fn every_reason_for_a_refusal_has_its_own_sentence() {
        use crate::store::QrRefusal;
        let mut sentences = std::collections::HashSet::new();
        for refusal in [
            QrRefusal::NotAvailable,
            QrRefusal::DeviceChanged,
            QrRefusal::PairedOtherwise,
            QrRefusal::NotVerifiedPhone,
            QrRefusal::NoProof,
        ] {
            let reason = refusal.reason().unwrap();
            let (result, _, _) = answer_with(vec![Ok(
                serde_json::json!({"result": "mismatch", "reason": reason}),
            )])
            .await;
            let sentence = result.unwrap_err().to_string();
            assert!(
                sentence.starts_with("The words were right, but "),
                "{sentence}"
            );
            assert!(sentence.contains("No change made."), "{sentence}");
            assert_ne!(sentence, refused_sentence("a reason of a newer version"));
            assert!(sentences.insert(sentence), "{reason}");
        }
        assert_eq!(QrRefusal::WrongWords.reason(), None);
    }

    /// Runs the terminal's side of a claimed window against scripted replies.
    /// Every question is answered with the same four words. Returns the
    /// result, the terminal's text and the number of confirmations sent.
    async fn answer_with(
        replies: Vec<Result<Value, subc_protocol::ErrorBody>>,
    ) -> (Result<Option<&'static str>, CliError>, String, usize) {
        let (_events, mut watch) = tokio::sync::mpsc::channel(1);
        let replies = std::cell::RefCell::new(replies.into_iter());
        let sent = std::cell::Cell::new(0);
        let mut output = Vec::new();
        let result = answer_claim(
            &mut watch,
            || std::future::ready(Ok("one two three four\n".to_owned())),
            |words| {
                assert_eq!(words, "one two three four");
                sent.set(sent.get() + 1);
                std::future::ready(Ok(replies.borrow_mut().next().expect("another reply")))
            },
            &mut output,
        )
        .await;
        (result, String::from_utf8(output).unwrap(), sent.get())
    }

    /// The person reads why this computer couldn't ask, without a code in
    /// brackets, and pairs in the same window once that is fixed.
    #[tokio::test]
    async fn a_failed_confirmation_says_why_and_asks_again_in_the_same_window() {
        let (result, output, sent) = answer_with(vec![
            Err(refusal(OperatorConfirmError::PresenceSetupRequired)),
            Err(refusal(OperatorConfirmError::Backoff {
                retry_after_ms: Some(12_000),
            })),
            Ok(serde_json::json!({"result": "granted"})),
        ])
        .await;
        result.unwrap();
        assert_eq!(sent, 3);
        assert_eq!(
            output,
            "Type the four words shown on the device (blank to decline): \
             This computer can't ask whether it's you yet. Run ck setup operator-prompt, then try again. \
             The code stays valid for two minutes after the scan, so you don't have to scan it again.\n\
             To try again, type the four words again (blank to decline): \
             You declined a moment ago, so this computer didn't ask again. Try again in 12 seconds. \
             The code stays valid for two minutes after the scan, so you don't have to scan it again.\n\
             To try again, type the four words again (blank to decline): "
        );
    }

    /// The words typed next would go into a question that is still on the
    /// terminal, so the command ends there.
    #[tokio::test]
    async fn an_unanswered_question_ends_the_command() {
        for (error, sentence) in [
            (
                OperatorConfirmError::PresenceTimedOut,
                "Nobody answered the question on this computer in time.",
            ),
            (
                OperatorConfirmError::ConnectionLost,
                "The CortexKit service on this computer didn't answer.",
            ),
        ] {
            let (result, output, sent) = answer_with(vec![Err(refusal(error))]).await;
            assert_eq!(
                result.unwrap_err().to_string(),
                format!("{sentence} This pairing has ended; run the command again for a new code.")
            );
            assert_eq!(sent, 1);
            assert_eq!(
                output,
                "Type the four words shown on the device (blank to decline): "
            );
        }
    }

    /// The words were right in both cases. A phone whose proof was refused is
    /// told apart from a wrong answer.
    #[tokio::test]
    async fn the_answer_says_what_became_of_an_android_phones_proof() {
        let unlocked = serde_json::json!({"state": "refused", "reason": "unlocked"});
        let sentence = crate::android_proof::wording::sentence(&unlocked).unwrap();
        let (granted, _, _) = answer_with(vec![Ok(
            serde_json::json!({"result": "granted", "proof": unlocked}),
        )])
        .await;
        assert_eq!(granted.unwrap(), Some(sentence));
        let (refused, _, _) = answer_with(vec![Ok(
            serde_json::json!({"result": "mismatch", "proof": unlocked}),
        )])
        .await;
        assert_eq!(refused.unwrap_err().to_string(), sentence);
        let (wrong, _, _) = answer_with(vec![Ok(serde_json::json!({"result": "mismatch"}))]).await;
        assert!(wrong
            .unwrap_err()
            .to_string()
            .contains("words did not match"));
    }

    #[tokio::test]
    async fn other_refusals_end_the_command_and_keep_only_unknown_codes() {
        for (code, message, shown) in [
            (
                "fed_operator_app_only",
                "This computer's safety level allows this change only from the Alfonso app.",
                "This computer's safety level allows this change only from the Alfonso app.",
            ),
            (
                "fed_target_unavailable",
                "could not read QR window",
                "could not read QR window (fed_target_unavailable)",
            ),
        ] {
            let (result, _, sent) =
                answer_with(vec![Err(subc_protocol::ErrorBody::new(code, message))]).await;
            assert_eq!(result.unwrap_err().to_string(), shown);
            assert_eq!(sent, 1);
        }
    }

    /// The window can end while the question to try again is open.
    #[tokio::test]
    async fn an_ended_window_stops_the_question_to_try_again() {
        let (events, mut watch) = tokio::sync::mpsc::channel(1);
        let asked = std::cell::Cell::new(false);
        let error = answer_claim(
            &mut watch,
            || {
                let first = !asked.replace(true);
                async move {
                    if first {
                        Ok("one two three four\n".to_owned())
                    } else {
                        std::future::pending().await
                    }
                }
            },
            |_| {
                events.try_send(br#"{"state":"expired"}"#.to_vec()).unwrap();
                std::future::ready(Ok(Err(refusal(
                    OperatorConfirmError::PresenceSetupRequired,
                ))))
            },
            &mut Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("window ended"), "{error}");
    }

    #[tokio::test]
    async fn ctrl_c_cancel_calls_pairing_qr_cancel_and_maps_outcomes() {
        let cancelled = cancel_window(42, |method, params| async move {
            assert_eq!(method, "callosum.pairing_qr_cancel");
            assert_eq!(params, serde_json::json!({"window_id": 42}));
            Ok(serde_json::json!({"result": "cancelled"}))
        })
        .await
        .unwrap();
        assert!(cancelled);

        let already_ended = cancel_window(42, |method, params| async move {
            assert_eq!(method, crate::PAIRING_QR_CANCEL_OPERATION);
            assert_eq!(params, serde_json::json!({"window_id": 42}));
            Err(subc_protocol::ErrorBody::new(
                "fed_pairing_not_pending",
                "QR window has already ended",
            ))
        })
        .await
        .unwrap();
        assert!(!already_ended);

        let failed = cancel_window(42, |_, _| async {
            Err(subc_protocol::ErrorBody::new(
                "fed_target_unavailable",
                "could not cancel QR window",
            ))
        })
        .await
        .unwrap_err();
        assert_eq!(failed.exit_code, EXIT_FAILURE);
    }

    #[tokio::test(start_paused = true)]
    async fn ctrl_c_cancel_times_out_on_a_hung_daemon() {
        let error = cancel_window(42, |_, _| {
            std::future::pending::<Result<Value, subc_protocol::ErrorBody>>()
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
    }

    #[test]
    fn qr_coloured_rendering_wraps_one_module_in_a_quiet_zone() {
        let light = "\x1b[37;47m▀";
        let rendered = render_qr_matrix(1, |x, y| x == 0 && y == 0);
        // The picture is lines of cells, each line dropping all attributes
        // at its end; no trailing newline, the caller's message supplies it.
        assert!(!rendered.ends_with('\n'));
        let margin_row = format!("{l}{l}{l}{l}{l}{l}{l}{l}{l}\x1b[0m", l = light);
        let code_row = format!("{l}{l}{l}{l}\x1b[30;47m▀{l}{l}{l}{l}\x1b[0m", l = light);
        assert_eq!(
            rendered,
            [
                margin_row.clone(),
                margin_row.clone(),
                code_row,
                margin_row.clone(),
                margin_row
            ]
            .join("\n")
        );
    }

    #[test]
    fn qr_coloured_rendering_paints_all_four_half_block_combinations() {
        // The left column is dark in both rows, the right one only below.
        let rendered = render_qr_matrix(2, |x, y| x == 0 || (x == 1 && y == 1));
        let light = "\x1b[37;47m▀";
        let line = rendered.split('\n').nth(2).expect("middle text row");
        assert_eq!(
            line,
            format!(
                "{l}{l}{l}{l}\x1b[30;40m▀\x1b[37;40m▀{l}{l}{l}{l}\x1b[0m",
                l = light
            )
        );
    }

    #[test]
    fn qr_coloured_rendering_round_trips_through_its_escapes() {
        let code = qrcode::QrCode::new(b"callosum pairing qr round trip").expect("test payload");
        let width = code.width();
        let padded = width + 2 * QR_QUIET_ZONE;
        let rendered = render_qr_coloured(&code);
        let lines: Vec<&str> = rendered.split('\n').collect();
        assert_eq!(lines.len(), padded.div_ceil(2));
        let mut grid = vec![false; padded * padded];
        for (row, line) in lines.iter().enumerate() {
            let body = line
                .strip_suffix("\x1b[0m")
                .expect("every line drops its attributes");
            let mut cells: Vec<&str> = body.split('▀').collect();
            assert!(cells.pop().is_some_and(|last| last.is_empty()));
            assert_eq!(cells.len(), padded, "every row spans the quiet zone");
            for (x, cell) in cells.iter().enumerate() {
                let sgr = cell
                    .strip_prefix("\x1b[")
                    .and_then(|rest| rest.strip_suffix('m'))
                    .expect("every cell sets its colours");
                let (top_dark, bottom_dark) = match sgr.split_once(';') {
                    Some(("30", "40")) => (true, true),
                    Some(("30", "47")) => (true, false),
                    Some(("37", "40")) => (false, true),
                    Some(("37", "47")) => (false, false),
                    other => panic!("unexpected cell colours: {other:?}"),
                };
                grid[row * 2 * padded + x] = top_dark;
                if row * 2 + 1 < padded {
                    grid[(row * 2 + 1) * padded + x] = bottom_dark;
                } else {
                    assert!(!bottom_dark, "past the last row a cell is light");
                }
            }
        }
        // The margin stays light, and the middle matches the module grid.
        let colours = code.to_colors();
        for y in 0..padded {
            for x in 0..padded {
                let margin = x < QR_QUIET_ZONE
                    || y < QR_QUIET_ZONE
                    || x >= QR_QUIET_ZONE + width
                    || y >= QR_QUIET_ZONE + width;
                if margin {
                    assert!(!grid[y * padded + x], "quiet zone is light at ({x}, {y})");
                } else {
                    assert_eq!(
                        grid[y * padded + x],
                        matches!(
                            colours[(y - QR_QUIET_ZONE) * width + (x - QR_QUIET_ZONE)],
                            qrcode::Color::Dark
                        ),
                        "module at ({x}, {y})"
                    );
                }
            }
        }
    }

    #[test]
    fn qr_plain_fallback_matches_todays_uncoloured_output() {
        let code =
            qrcode::QrCode::new(b"callosum pairing qr plain fallback").expect("test payload");
        assert_eq!(
            render_qr_plain(&code),
            code.render::<qrcode::render::unicode::Dense1x2>()
                .quiet_zone(true)
                .build()
        );
        assert!(
            !render_qr_plain(&code).contains('\x1b'),
            "the fallback carries no escapes"
        );
    }

    #[test]
    fn qr_options_cannot_mix_ceremonies_or_choose_computer_class() {
        for args in [
            vec!["--qr", "--class", "computer", "--expose-profile", "mobile"],
            vec!["--qr", "--device", "phone", "--confirm-code", "code"],
            vec!["--qr"],
        ] {
            assert!(parse(&args.into_iter().map(OsString::from).collect::<Vec<_>>()).is_err());
        }
        assert!(parse(
            &["--qr", "--class", "phone", "--expose-profile", "mobile"].map(OsString::from)
        )
        .is_ok());
        assert!(matches!(
            parse(&["--qr", "--class", "phone"].map(OsString::from)).unwrap(),
            Purpose::Pair { class, group: None } if class == "phone"
        ));
        assert!(matches!(
            parse(&["--qr", "--class", "phone", "--group", "mobile"].map(OsString::from)).unwrap(),
            Purpose::Pair { group: Some(group), .. } if group == "mobile"
        ));
    }

    #[test]
    fn qr_attest_option_takes_a_fingerprint_and_no_class_or_group() {
        let fingerprint = "0123456789abcdefABCDEF0123456789";
        for args in [
            vec!["--qr", "--attest", fingerprint, "--class", "phone"],
            vec![
                "--qr",
                "--attest",
                fingerprint,
                "--expose-profile",
                "mobile",
            ],
            vec!["--qr", "--class", "phone", "--attest", fingerprint],
            vec!["--qr", "--attest", "0123"],
            vec!["--qr", "--attest", "zz23456789abcdef0123456789abcdef"],
            vec!["--attest", fingerprint],
        ] {
            let refused = parse(&args.into_iter().map(OsString::from).collect::<Vec<_>>());
            assert!(refused.is_err());
        }
        let error =
            parse(&["--qr", "--attest", fingerprint, "--class", "phone"].map(OsString::from))
                .err()
                .unwrap();
        assert!(error.to_string().contains("can't be combined with --class"));
        let options = parse(&["--qr", "--attest", fingerprint].map(OsString::from)).unwrap();
        assert!(matches!(
            options,
            Purpose::Attest { fingerprint } if fingerprint == "0123456789abcdefabcdef0123456789"
        ));
    }
}
