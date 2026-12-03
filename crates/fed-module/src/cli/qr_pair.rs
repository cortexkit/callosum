use super::*;
use crate::store::{
    qr_cli_confirm, qr_cli_confirm_attest, qr_cli_decline, qr_cli_open, qr_cli_window,
    QrAttestOutcome, QrWindow, QrWindowWatch, RegistryPairingDevice, QR_WINDOW_MS,
};
use fed_core::pairing::{derive_psk, QrPayload};
use std::{
    collections::HashSet,
    io::{self, IsTerminal},
    sync::mpsc,
    time::Duration,
};

const PENDING: &str = "qr_pairing";
const CONSUMED: &str = "A device used this code but wasn't added. If your phone couldn't connect, someone may have photographed the code.";

/// What the window is for: pairing a new phone, simulator or app under a class
/// and group, or recording a release-build proof for an already-paired phone.
enum Purpose {
    Pair { class: String, group: String },
    Attest { fingerprint: String },
}

struct Options {
    purpose: Purpose,
    store: Option<PathBuf>,
}

const USAGE: &str =
    "use pair --qr --class <phone|sim|app> --expose-profile <group>, or pair --qr --attest <fingerprint>";

fn parse(args: &[OsString]) -> Result<Options, CliError> {
    let (mut qr, mut class, mut group, mut store) = (false, None, None, None);
    let mut attest = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--qr" if !qr => { qr = true; i += 1; }
            "--class" => class = Some(parse_string_flag(args, &mut i, "--class")?),
            "--expose-profile" => group = Some(parse_string_flag(args, &mut i, "--expose-profile")?),
            "--attest" => attest = Some(parse_string_flag(args, &mut i, "--attest")?),
            "--store" => store = Some(parse_path_flag(args, &mut i, "--store")?),
            other => return Err(CliError::usage(format!("unexpected QR pairing argument {other:?}; QR and typed-code ceremonies cannot be combined"))),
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
                "--attest records a proof for a paired phone and can't be combined with --class or --expose-profile",
            ));
        }
        let fingerprint = fingerprint.to_ascii_lowercase();
        if fingerprint.len() != 32 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CliError::usage(
                "--attest takes a device fingerprint of 32 hex digits",
            ));
        }
        return Ok(Options {
            purpose: Purpose::Attest { fingerprint },
            store,
        });
    }
    let class = require_flag(class, "--class")?;
    if !matches!(class.as_str(), "phone" | "sim" | "app") {
        return Err(CliError::usage(USAGE));
    }
    Ok(Options {
        purpose: Purpose::Pair {
            class,
            group: require_flag(group, "--expose-profile")?,
        },
        store,
    })
}

fn failure(error: impl std::fmt::Display) -> CliError {
    CliError::new(EXIT_FAILURE, format!("QR pairing: {error}"))
}

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    let options = parse(args)?;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(CliError::usage(
            "QR pairing requires a terminal; use the typed code for scripted pairing",
        ));
    }
    let store = daemon_store_path(options.store).ok_or_else(|| failure("set FED_STORE_PATH"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failure)?;
    let opened: OpenedWindow = runtime.block_on(async {
        let consumer = subc_client_rs::SubcConsumer::connect_default(
            subc_client_rs::ConsumerOptions::default(),
        )
        .await
        .map_err(failure)?;
        let ops = super::computer_pair::DaemonOps {
            consumer: consumer.into(),
        };
        let params = match &options.purpose {
            Purpose::Pair { class, group } => {
                serde_json::json!({"class": class, "expose_profile": group})
            }
            Purpose::Attest { fingerprint } => serde_json::json!({"attest": fingerprint}),
        };
        let opened = ops
            .call_management(crate::PAIRING_QR_OPEN_OPERATION, params)
            .await
            .map_err(|error| failure(error.message))?;
        serde_json::from_value(opened).map_err(failure)
    })?;
    let id = opened.window_id;
    let text = opened.qr_payload;
    let qr = qrcode::QrCode::new(text.as_bytes()).map_err(failure)?;
    let mut output = io::stdout().lock();
    let result = (|| {
        writeln!(
            output,
            "Scan on your phone. This code expires in five minutes.\n{}\n{text}",
            qr.render::<qrcode::render::unicode::Dense1x2>()
                .quiet_zone(true)
                .build()
        )
        .map_err(failure)?;
        output.flush().map_err(failure)?;
        wait(&store, id, &mut output)
    })();
    if result.is_err() {
        let _ = qr_cli_decline(&store, id, unix_now_ms());
    }
    if let Ok(Some(row)) = qr_cli_window(&store, id, unix_now_ms()) {
        warn_consumed(&row, &mut output)?;
    }
    result
}

#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct OpenedWindow {
    pub window_id: i64,
    pub qr_payload: String,
    pub expires_at_ms: u64,
}

/// Validate and encode the QR payload before replacing a live pairing window.
pub(crate) fn open_window(
    profile: &Path,
    store: &Path,
    class: &str,
    group: &str,
    listen_addr: Option<&str>,
) -> Result<OpenedWindow, CliError> {
    if !matches!(class, "phone" | "sim" | "app") {
        return Err(CliError::usage("class must be phone, sim or app"));
    }
    let loaded = load_profile_at_store(profile, Some(store.to_path_buf()))?;
    registry_pair::validate_exposure(&loaded, group)?;
    validate_declared_exposure(&loaded.profile, Some(group), class)?;
    open_with(&loaded, listen_addr, |psk, credential, now| {
        qr_cli_open(store, psk, class, group, credential, now)
    })
}

fn open_with(
    loaded: &LoadedProfile,
    listen_addr: Option<&str>,
    open: impl FnOnce(&[u8; 32], &Path, u64) -> Result<i64, cortexkit_store::StoreError>,
) -> Result<OpenedWindow, CliError> {
    let credential = loaded.document.pointer("/rendezvous/device_token_path").and_then(Value::as_str).map(Path::new).ok_or_else(|| failure("no account device list; enroll with rendezvous, or use ck callosum pair with the typed code"))?;
    let hints =
        crate::rdv_control::qr_lan_hints(listen_addr.or(loaded.profile.listen_addr.as_deref()))
            .map_err(failure)?;
    if hints.is_empty() {
        return Err(failure(
            "no LAN IPv4 listener address is available; check the listener or use the typed code",
        ));
    }
    let secret: [u8; 32] = rand::random();
    let now = unix_now_ms();
    let payload = QrPayload {
        computer_key: loaded.own_public_key,
        secret,
        expiry_unix: u32::try_from((now + QR_WINDOW_MS) / 1000).map_err(failure)?,
        name: computer_name(),
        hints,
    };
    let text = payload.encode().map_err(failure)?;
    qrcode::QrCode::new(text.as_bytes()).map_err(failure)?;
    let id = open(&derive_psk(loaded.own_public_key, &secret), credential, now).map_err(failure)?;
    Ok(OpenedWindow {
        window_id: id,
        qr_payload: text,
        expires_at_ms: now + QR_WINDOW_MS,
    })
}

pub(crate) fn open_managed(
    store: &Path,
    class: &str,
    group: &str,
    attest: Option<&str>,
    listen_addr: &str,
) -> Result<OpenedWindow, CliError> {
    let own = load_own_public_key(Some(store.to_path_buf()))?;
    if attest.is_none() {
        let profile = read_device_policy(store)?;
        if !profile.expose_profiles.contains_key(group) {
            return Err(CliError::unknown_expose_profile(group));
        }
        validate_declared_exposure(&profile, Some(group), class)?;
    }
    let hints = crate::rdv_control::qr_lan_hints(Some(listen_addr)).map_err(failure)?;
    if hints.is_empty() {
        return Err(failure(
            "no LAN IPv4 listener address is available; check the listener or use the typed code",
        ));
    }
    let secret: [u8; 32] = rand::random();
    let now = unix_now_ms();
    let payload = QrPayload {
        computer_key: own,
        secret,
        expiry_unix: u32::try_from((now + QR_WINDOW_MS) / 1000).map_err(failure)?,
        name: computer_name(),
        hints,
    }
    .encode()
    .map_err(failure)?;
    qrcode::QrCode::new(payload.as_bytes()).map_err(failure)?;
    let window_id = crate::store::qr_cli_open_managed(
        store,
        &derive_psk(own, &secret),
        class,
        group,
        attest,
        now,
    )
    .map_err(failure)?;
    Ok(OpenedWindow {
        window_id,
        qr_payload: payload,
        expires_at_ms: now + QR_WINDOW_MS,
    })
}

pub(crate) fn confirm_managed(store: &Path, row: &QrWindow, typed: &str) -> Result<bool, CliError> {
    let own = load_own_public_key(Some(store.to_path_buf()))?;
    let outcome =
        crate::store::qr_cli_confirm_managed(store, row.id, typed, unix_now_ms(), Some(own))
            .map_err(failure)?;
    if let RdvPairingConfirmationOutcome::GrantedJournalRepairFailed { reason } = &outcome {
        eprintln!("ck-callosum: warning: trust granted; journal repair failed: {reason} — a future trust import will retire this peer; re-pair after fixing the journal");
    }
    Ok(matches!(
        outcome,
        RdvPairingConfirmationOutcome::Granted
            | RdvPairingConfirmationOutcome::GrantedJournalRepairFailed { .. }
    ))
}

fn foreign_notices(
    sources: Vec<String>,
    seen: &mut HashSet<String>,
    output: &mut impl Write,
) -> Result<(), CliError> {
    for source in sources {
        if seen.insert(source.clone()) {
            writeln!(
                output,
                "A device that isn't on your account tried this code: {source}"
            )
            .map_err(failure)?;
        }
    }
    Ok(())
}

fn warn_consumed(row: &QrWindow, output: &mut impl Write) -> Result<(), CliError> {
    if row.claimed_at_ms.is_some() && row.state != "granted" {
        writeln!(output, "{CONSUMED}").map_err(failure)?;
    }
    Ok(())
}

fn wait(store: &Path, id: i64, output: &mut impl Write) -> Result<(), CliError> {
    let mut seen = HashSet::new();
    let mut input = None;
    let mut watch = QrWindowWatch::open(store, id).map_err(failure)?;
    loop {
        let polled = watch.poll(unix_now_ms()).map_err(failure)?;
        let row = polled.window.ok_or_else(|| failure("window disappeared"))?;
        match row.state.as_str() {
            "open" => foreign_notices(polled.foreign_sources, &mut seen, output)?,
            "pending" => {
                if input.is_none() {
                    writeln!(output, "{}", confirmation_line(&row)).map_err(failure)?;
                    if let Some(target) = row.attest_target {
                        writeln!(output, "{}", attest_prompt(&row, target)).map_err(failure)?;
                    }
                    write!(
                        output,
                        "Type the four words shown on your phone (blank to decline): "
                    )
                    .map_err(failure)?;
                    output.flush().map_err(failure)?;
                    let (tx, rx) = mpsc::channel();
                    std::thread::spawn(move || {
                        let mut line = String::new();
                        let _ = io::stdin().read_line(&mut line);
                        let _ = tx.send(line);
                    });
                    input = Some(rx);
                }
                if let Ok(typed) = input.as_ref().expect("input initialized").try_recv() {
                    if typed.trim().is_empty() {
                        qr_cli_decline(store, id, unix_now_ms()).map_err(failure)?;
                    } else {
                        report_confirmation(confirm_managed(store, &row, &typed)?, &row, output)?;
                    }
                }
            }
            "granted" if row.attest_target.is_some() => {
                writeln!(
                    output,
                    "Release build recorded. Nothing else about the phone changed."
                )
                .map_err(failure)?;
                return Ok(());
            }
            "granted" => {
                writeln!(output, "Phone paired.").map_err(failure)?;
                return Ok(());
            }
            "declined" if row.attest_target.is_some() => {
                writeln!(
                    output,
                    "Nothing recorded: declined, the words didn't match, or no verified release build arrived."
                )
                .map_err(failure)?;
                return Ok(());
            }
            "declined" => {
                writeln!(output, "Not paired: declined or the words didn't match.")
                    .map_err(failure)?;
                return Ok(());
            }
            "expired" => {
                writeln!(output, "Pairing expired. Show a new code to try again.")
                    .map_err(failure)?;
                return Ok(());
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

// Device and computer names come from the account registry or the hostname;
// show them through the same filter the QR codec uses.
fn safe_label(label: &str) -> String {
    fed_core::pairing::display_safe(label)
}

fn confirmation_line(row: &QrWindow) -> String {
    format!(
        "{} at {}{}",
        safe_label(row.name.as_deref().unwrap_or("(no name from the registry)")),
        safe_label(row.source.as_deref().unwrap_or("unknown address")),
        row.release_build_suffix()
    )
}

/// The operator's question for an attest-only window, which names the
/// already-paired phone `key`. The computer's operator confirmation prompt shows it as is.
pub(crate) fn attest_prompt(row: &QrWindow, key: PublicKey) -> String {
    let fingerprint = key.fingerprint();
    format!(
        "Record a verified release build for \"{}\" (key {} {})?",
        safe_label(row.name.as_deref().unwrap_or("(no name from the registry)")),
        &fingerprint[..4],
        &fingerprint[4..8]
    )
}

fn computer_name() -> String {
    let mut name = safe_label(
        &hostname::get()
            .ok()
            .and_then(|name| name.into_string().ok())
            .unwrap_or_else(|| "Computer".into()),
    );
    while name.len() > 64 {
        name.pop();
    }
    name
}

#[cfg(test)]
fn complete(
    profile: &Path,
    store: &Path,
    row: &QrWindow,
    typed: &str,
    output: &mut impl Write,
) -> Result<(), CliError> {
    report_confirmation(
        confirm_window_with_output(profile, store, row, typed, output)?,
        row,
        output,
    )
}

fn report_confirmation(
    granted: bool,
    row: &QrWindow,
    output: &mut impl Write,
) -> Result<(), CliError> {
    if !granted {
        let message = if row.attest_target.is_some() {
            "Nothing was recorded: the words didn't match, no verified release build arrived, or the phone is no longer a verified phone."
        } else {
            "Those words didn't match, or the window is no longer current. Nothing was paired."
        };
        writeln!(output, "{message}").map_err(failure)?;
    }
    Ok(())
}

/// Publish the profile's pending peer before committing trust, then remove only
/// the marker owned by QR pairing, just as the terminal ceremony does.
pub(crate) fn confirm_window(
    profile: &Path,
    store: &Path,
    row: &QrWindow,
    typed: &str,
) -> Result<bool, CliError> {
    confirm_window_with_output(profile, store, row, typed, &mut io::stderr().lock())
}

fn confirm_window_with_output(
    profile: &Path,
    store: &Path,
    row: &QrWindow,
    typed: &str,
    output: &mut impl Write,
) -> Result<bool, CliError> {
    let key = row.peer.ok_or_else(|| failure("pending device missing"))?;
    if row.attest_target.is_some() {
        // The phone is already paired: its profile entry, pairing id and
        // keys stay as they are, and only the store records the proof.
        let outcome =
            qr_cli_confirm_attest(store, row.id, typed, unix_now_ms()).map_err(failure)?;
        tracing::info!(target: "runtime",
            "QR attest-only window {} for {} (fp {}): {}",
            row.id,
            safe_label(row.name.as_deref().unwrap_or("(no name from the registry)")),
            &key.fingerprint()[..8],
            outcome.label(),
        );
        return Ok(outcome == QrAttestOutcome::Recorded);
    }
    // Both profile edits and the trust grant between them run under the
    // cross-process profile lock, so no other edit lands between a read and
    // its write.
    let _edit = ProfileEditLock::acquire(profile)?;
    let mut loaded = load_profile_at_store(profile, Some(store.to_path_buf()))?;
    let device = RegistryPairingDevice {
        public_key: key,
        name: row
            .name
            .clone()
            .unwrap_or_else(|| "(no name from the registry)".into()),
        platform: String::new(),
        unavailable: false,
    };
    registry_pair::ensure_available(&device, &loaded)?;
    registry_pair::add_pending_with_marker(
        profile,
        &mut loaded,
        &device,
        &row.class,
        &row.group,
        PENDING,
    )?;
    let granted = qr_cli_confirm(store, row.id, typed, unix_now_ms()).map_err(failure);
    // The profile is not transactional with SQLite. As in typed registry pairing,
    // publish a pending peer first, commit trust, then remove only our marker.
    let mut latest = load_profile_at_store(profile, Some(store.to_path_buf()))?;
    let peers = peers_array_mut(&mut latest.document)?;
    if matches!(
        granted,
        Ok(RdvPairingConfirmationOutcome::Granted
            | RdvPairingConfirmationOutcome::GrantedJournalRepairFailed { .. })
    ) {
        if let Some(peer) = peers.iter_mut().find(|peer| {
            peer["public_key_hex"].as_str() == Some(&key.to_hex()) && peer.get(PENDING).is_some()
        }) {
            peer.as_object_mut()
                .expect("validated peer")
                .remove(PENDING);
        }
    } else {
        peers.retain(|peer| {
            peer["public_key_hex"].as_str() != Some(&key.to_hex()) || peer.get(PENDING).is_none()
        });
    }
    write_loaded_profile(profile, &latest)?;
    match granted? {
        RdvPairingConfirmationOutcome::Granted => Ok(true),
        RdvPairingConfirmationOutcome::GrantedJournalRepairFailed { reason } => {
            writeln!(
                output,
                "ck-callosum: warning: trust granted; journal repair failed: {reason} — a future \
                 trust import will retire this peer; re-pair after fixing the journal"
            )
            .map_err(failure)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::qr_pairing_tests::Fixture;

    #[test]
    fn qr_attestation_cli_confirmation_only_marks_release_phones() {
        let f = Fixture::new();
        let id = f.open();
        assert!(f
            .store
            .qr_claim(id, f.phone, "192.0.2.1:80", unix_now_ms())
            .unwrap());
        f.store.qr_pending(id, &[0; 32]).unwrap();
        let mut row = f.row(id);
        assert_eq!(confirmation_line(&row), "Test phone at 192.0.2.1:80");
        f.store
            .qr_record_attestation(
                id,
                Some(&crate::qr_pairing::attestation_tests::production_key()),
                unix_now_ms(),
            )
            .unwrap();
        row = f.row(id);
        assert_eq!(
            confirmation_line(&row),
            "Test phone at 192.0.2.1:80 (release build verified)"
        );
        row.class = "computer".into();
        assert_eq!(confirmation_line(&row), "Test phone at 192.0.2.1:80");
    }

    #[test]
    fn qr_cli_refuses_without_a_bound_signed_device_list() {
        let fixture = Fixture::new();
        fixture
            .store
            .qr_select_credential(None, unix_now_ms())
            .unwrap();
        let error = qr_cli_open(
            &fixture.path,
            &[1; 32],
            "phone",
            "mobile",
            &fixture.credential,
            unix_now_ms(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("signed device list"));
        assert!(error.to_string().contains("typed code"));
    }

    #[test]
    fn qr_options_cannot_mix_ceremonies_or_choose_computer_class() {
        for args in [
            vec!["--qr", "--class", "computer", "--expose-profile", "mobile"],
            vec!["--qr", "--device", "phone", "--confirm-code", "code"],
            vec!["--qr", "--class", "phone"],
        ] {
            assert!(parse(&args.into_iter().map(OsString::from).collect::<Vec<_>>()).is_err());
        }
        assert!(parse(
            &["--qr", "--class", "phone", "--expose-profile", "mobile"].map(OsString::from)
        )
        .is_ok());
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
            options.purpose,
            Purpose::Attest { fingerprint } if fingerprint == "0123456789abcdefabcdef0123456789"
        ));
    }

    #[test]
    fn foreign_notice_is_shown_once_per_source() {
        let mut output = Vec::new();
        let mut seen = HashSet::new();
        foreign_notices(vec!["192.0.2.1".into()], &mut seen, &mut output).unwrap();
        foreign_notices(
            vec!["192.0.2.1".into(), "192.0.2.2".into()],
            &mut seen,
            &mut output,
        )
        .unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(
            output
                .matches("A device that isn't on your account tried this code")
                .count(),
            2
        );
        assert_eq!(output.matches("192.0.2.1").count(), 1);
    }

    #[test]
    fn qr_grant_survives_journal_repair_failure() {
        let fixture = Fixture::new();
        let id = fixture.open();
        assert!(fixture
            .store
            .qr_claim(id, fixture.phone, "192.0.2.1:80", unix_now_ms())
            .unwrap());
        let words = "river apple cloud lamp";
        fixture
            .store
            .qr_pending(id, &fed_core::pairing::typed_words_audit_hash(words))
            .unwrap();
        let profile = fixture.dir.join("profile.json");
        let mut document = Value::Object(new_profile_document(&fixture.dir.join("key.json")));
        document["expose_profiles"] = serde_json::json!({"mobile":{"expose":[]}});
        std::fs::write(&profile, document.to_string()).unwrap();
        std::fs::write(
            fixture.dir.join("roster-retirements.jsonl"),
            "not a journal record\n",
        )
        .unwrap();

        let mut output = Vec::new();
        complete(
            &profile,
            &fixture.path,
            &fixture.row(id),
            words,
            &mut output,
        )
        .expect("a committed QR grant must still succeed when journal repair fails");
        assert_eq!(fixture.row(id).state, "granted");
        assert!(fixture
            .store
            .roster_entry(fixture.phone)
            .unwrap()
            .unwrap()
            .effective_verified());
        let loaded = load_profile_at_store(&profile, Some(fixture.path.clone())).unwrap();
        assert_eq!(
            loaded.profile.peers.len(),
            1,
            "a committed QR grant must keep the profile peer"
        );
        assert_eq!(
            loaded.document["peers"][0]["public_key_hex"],
            fixture.phone.to_hex()
        );
        assert!(loaded.document["peers"][0].get(PENDING).is_none());
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("ck-callosum: warning: trust granted; journal repair failed:"));
        assert!(output.contains("roster retirement journal line 1 is malformed"));
        assert!(output.contains(
            "a future trust import will retire this peer; re-pair after fixing the journal"
        ));
        assert!(!output.contains("Nothing was paired"));
        let mut consumed_warning = Vec::new();
        warn_consumed(&fixture.row(id), &mut consumed_warning).unwrap();
        assert!(consumed_warning.is_empty());
    }

    #[test]
    fn qr_cli_words_gate_roster_and_profile_group() {
        for typed in ["RIVER \tapple CLOUD lamp", "y", "river apple cloud lamb"] {
            let fixture = Fixture::new();
            let id = fixture.open();
            assert!(fixture
                .store
                .qr_claim(id, fixture.phone, "192.0.2.1:80", unix_now_ms())
                .unwrap());
            fixture
                .store
                .qr_pending(
                    id,
                    &fed_core::pairing::typed_words_audit_hash("river apple cloud lamp"),
                )
                .unwrap();
            let profile = fixture.dir.join("profile.json");
            let mut document = Value::Object(new_profile_document(&fixture.dir.join("key.json")));
            document["expose_profiles"] = serde_json::json!({"mobile":{"expose":[]}});
            std::fs::write(&profile, document.to_string()).unwrap();
            complete(
                &profile,
                &fixture.path,
                &fixture.row(id),
                typed,
                &mut Vec::new(),
            )
            .unwrap();
            let loaded = load_profile_at_store(&profile, Some(fixture.path.clone())).unwrap();
            if typed.starts_with("RIVER") {
                assert_eq!(fixture.row(id).state, "granted");
                assert_eq!(loaded.profile.peers.len(), 1);
                assert_eq!(loaded.document["peers"][0]["expose_profile"], "mobile");
                assert!(loaded.document["peers"][0].get(PENDING).is_none());
            } else {
                assert_eq!(fixture.row(id).state, "declined");
                assert!(loaded.profile.peers.is_empty());
                assert!(fixture.store.roster_entry(fixture.phone).unwrap().is_none());
            }
            let mut warning = Vec::new();
            warn_consumed(&fixture.row(id), &mut warning).unwrap();
            assert_eq!(warning.is_empty(), typed.starts_with("RIVER"));
        }
    }
}
