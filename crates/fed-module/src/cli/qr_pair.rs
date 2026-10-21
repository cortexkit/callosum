use super::*;
use crate::store::{
    qr_cli_confirm, qr_cli_decline, qr_cli_foreign_sources, qr_cli_open, qr_cli_window, QrWindow,
    RegistryPairingDevice, QR_WINDOW_MS,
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

struct Options {
    class: String,
    group: String,
    store: Option<PathBuf>,
}

fn parse(args: &[OsString]) -> Result<Options, CliError> {
    let (mut qr, mut class, mut group, mut store) = (false, None, None, None);
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--qr" if !qr => { qr = true; i += 1; }
            "--class" => class = Some(parse_string_flag(args, &mut i, "--class")?),
            "--expose-profile" => group = Some(parse_string_flag(args, &mut i, "--expose-profile")?),
            "--store" => store = Some(parse_path_flag(args, &mut i, "--store")?),
            other => return Err(CliError::usage(format!("unexpected QR pairing argument {other:?}; QR and typed-code ceremonies cannot be combined"))),
        }
    }
    let class = require_flag(class, "--class")?;
    if !qr || !matches!(class.as_str(), "phone" | "sim") {
        return Err(CliError::usage(
            "use pair --qr --class <phone|sim> --expose-profile <group>",
        ));
    }
    Ok(Options {
        class,
        group: require_flag(group, "--expose-profile")?,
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
    let path = registry_pair::default_profile_path()?;
    let store = resolve_store_path(options.store)
        .or_else(|| data_home().map(|path| path.join("cortexkit/callosum/store.db")))
        .ok_or_else(|| failure("set FED_STORE_PATH"))?;
    let opened = open_window(&path, &store, &options.class, &options.group, None)?;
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
        wait(&path, &store, id, &mut output)
    })();
    if result.is_err() {
        let _ = qr_cli_decline(&store, id, unix_now_ms());
    }
    if let Ok(Some(row)) = qr_cli_window(&store, id, unix_now_ms()) {
        warn_consumed(&row, &mut output)?;
    }
    result
}

#[derive(serde::Serialize)]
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
    if !matches!(class, "phone" | "sim") {
        return Err(CliError::usage("class must be phone or sim"));
    }
    let loaded = load_profile(profile)?;
    registry_pair::validate_exposure(&loaded, group)?;
    let credential = loaded.profile.rendezvous.as_ref().ok_or_else(|| failure("no account device list; enroll with rendezvous, or use ck callosum pair with the typed code"))?;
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
    let id = qr_cli_open(
        store,
        &derive_psk(loaded.own_public_key, &secret),
        class,
        group,
        &credential.device_token_path,
        now,
    )
    .map_err(failure)?;
    Ok(OpenedWindow {
        window_id: id,
        qr_payload: text,
        expires_at_ms: now + QR_WINDOW_MS,
    })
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

fn wait(profile: &Path, store: &Path, id: i64, output: &mut impl Write) -> Result<(), CliError> {
    let mut seen = HashSet::new();
    let mut input = None;
    loop {
        let row = qr_cli_window(store, id, unix_now_ms())
            .map_err(failure)?
            .ok_or_else(|| failure("window disappeared"))?;
        match row.state.as_str() {
            "open" => foreign_notices(
                qr_cli_foreign_sources(store, id).map_err(failure)?,
                &mut seen,
                output,
            )?,
            "pending" => {
                if input.is_none() {
                    writeln!(
                        output,
                        "{} at {}",
                        safe_label(row.name.as_deref().unwrap_or("Device")),
                        safe_label(row.source.as_deref().unwrap_or("unknown address"))
                    )
                    .map_err(failure)?;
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
                        complete(profile, store, &row, &typed, output)?;
                    }
                }
            }
            "granted" => {
                writeln!(output, "Phone paired.").map_err(failure)?;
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

fn complete(
    profile: &Path,
    store: &Path,
    row: &QrWindow,
    typed: &str,
    output: &mut impl Write,
) -> Result<(), CliError> {
    if !confirm_window(profile, store, row, typed)? {
        writeln!(
            output,
            "Those words didn't match, or the window is no longer current. Nothing was paired."
        )
        .map_err(failure)?;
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
    let key = row.peer.ok_or_else(|| failure("pending device missing"))?;
    let mut loaded = load_profile(profile)?;
    let device = RegistryPairingDevice {
        public_key: key,
        name: row.name.clone().unwrap_or_else(|| "Phone".into()),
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
    let mut latest = load_profile(profile)?;
    let peers = peers_array_mut(&mut latest.document)?;
    if matches!(granted, Ok(true)) {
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
    write_validated_profile(profile, &latest.document, latest.own_public_key)?;
    granted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::qr_pairing_tests::Fixture;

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
    fn qr_options_cannot_mix_ceremonies_or_choose_mac_class() {
        for args in [
            vec!["--qr", "--class", "mac", "--expose-profile", "mobile"],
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
            let loaded = load_profile(&profile).unwrap();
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
