use super::*;
use sha2::{Digest, Sha256};

fn window() -> QrWindow {
    QrWindow {
        id: 42,
        psk: [0; 32],
        class: "phone".into(),
        group: Some("mobile".into()),
        expires_at_ms: 300_000,
        state: "pending".into(),
        peer: Some(fed_core::identity::PublicKey::try_from_bytes([7; 32]).unwrap()),
        source: Some("192.0.2.8:49153".into()),
        name: Some("iPhone".into()),
        claimed_at_ms: Some(1),
        words_hash: Some(vec![1; 32]),
        failed_trials: 0,
        attest_public_key: None,
        attest_target: None,
        android_proof: None,
        already_paired: false,
    }
}

fn event(row: &QrWindow) -> Value {
    let notices = Notices::default().update(row, vec![]);
    assert_eq!(notices.len(), 1);
    serde_json::from_slice(&notices[0].to_bytes()).unwrap()
}

#[test]
fn claimed_without_registry_name_is_null() {
    let mut row = window();
    row.name = None;
    let notice = event(&row);
    assert_eq!(notice["state"], "claimed");
    assert_eq!(notice["device_name"], Value::Null);
    row.name = Some("i\u{202e}Phone\n\u{1b}[31m".into());
    assert_eq!(event(&row)["device_name"], "iPhone[31m");
    row.name = Some(String::new());
    assert_eq!(event(&row)["device_name"], "");
}

#[test]
fn claimed_fingerprint_is_full_lowercase_hex() {
    let notice = event(&window());
    let fingerprint = notice["fingerprint"]
        .as_str()
        .expect("fingerprint is a string");
    assert_eq!(fingerprint, "4bb06f8e4e3a7715d201d573d0aa4237");
    assert_eq!(fingerprint.len(), 32);
    assert!(fingerprint
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
}

#[tokio::test]
async fn registry_without_name_claims_and_watches_as_null() {
    use crate::{qr_pairing::TrialLimits, runtime::qr_pairing_tests::Phone};
    for snapshot in [true, false] {
        let log_mark = crate::rdv_control::install_test_logger();
        let f = Fixture::new();
        let binding = f.store.qr_account_binding().unwrap().unwrap();
        let registry_row = (f.phone, &[][..], None, None, false);
        if snapshot {
            f.store
                .rdv_apply_authoritative_registry_snapshot_bound(
                    &[registry_row],
                    2,
                    &[],
                    &[],
                    Some(&binding),
                    &[],
                )
                .unwrap();
        } else {
            f.store
                .rdv_apply_authoritative_registry_row_bound(
                    registry_row,
                    2,
                    None,
                    None,
                    Some(&binding),
                    None,
                    None,
                )
                .unwrap();
        }
        let name: Option<String> = rusqlite::Connection::open(&f.path)
            .unwrap()
            .query_row(
                "SELECT name FROM qr_account_devices WHERE peer_pubkey_hex=?1",
                [f.phone.to_hex()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(name, None, "a missing registry name must be stored as NULL");
        let service = setup(&f);
        let id = f.open_with_distinct_log_id();
        let (addr, shutdown, listener, _) = f.listener(TrialLimits::default()).await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let watch_service = service.clone();
        let watch = tokio::spawn(async move {
            watch_service
                .watch_loop(id, |notice| {
                    let tx = tx.clone();
                    async move { tx.send(notice).await.is_ok() }
                })
                .await
        });
        assert_eq!(next_notice(&mut rx).await, json!({"state":"open"}));
        let mut phone = Phone::dial(&f, addr).await;
        let claimed = next_notice(&mut rx).await;
        assert_eq!(claimed["state"], "claimed");
        assert_eq!(claimed["device_name"], Value::Null);
        assert_eq!(claimed["fingerprint"], f.phone.fingerprint());
        assert_eq!(claimed["source_addr"], "127.0.0.1");
        assert!(f.row(id).name.is_none());
        assert_eq!(
            reply(
                service
                    .confirm_with(
                        Some(&Principal::Direct),
                        &json!({"params":{"window_id":id,"words":phone.words}}),
                        |summary| async move {
                            assert!(summary.contains("(no name from the registry)"));
                            Ok(())
                        },
                    )
                    .await
            ),
            json!({"result":"granted"})
        );
        assert_eq!(next_notice(&mut rx).await, json!({"state":"granted"}));
        assert!(matches!(watch.await.unwrap(), HandlerOutcome::Streamed));
        assert!(rx.recv().await.is_none());
        phone.result(&fed_core::pairing::granted_frame()).await;
        shutdown.cancel();
        listener.await.unwrap();
        let window = format!("window_id={id} ");
        assert_eq!(
            crate::rdv_control::test_records_since(log_mark)
                .iter()
                .filter(|record| {
                    record.target == "runtime"
                        && record.level == tracing::Level::INFO
                        && record
                            .message
                            .starts_with("a device claimed a QR pairing window; ")
                        && record.message.contains(&window)
                        && record
                            .message
                            .contains("name=\"(no name from the registry)\"")
                })
                .count(),
            1,
            "the claim log must describe the absence, not invent a name"
        );
    }
}

#[test]
fn claimed_and_foreign_attempt_use_the_same_ip_without_port_or_relay() {
    for (socket, ip) in [
        ("relay", "relay"),
        ("192.0.2.8:49153", "192.0.2.8"),
        ("[2001:db8::8]:49153", "2001:db8::8"),
        ("2001:db8::8", "2001:db8::8"),
    ] {
        let mut row = window();
        row.source = Some(socket.into());
        let notices = Notices::default().update(&row, vec![socket.into(), ip.into()]);
        assert_eq!(notices.len(), 2, "foreign attempts deduplicate by IP");
        let foreign: Value = serde_json::from_slice(&notices[0].to_bytes()).unwrap();
        let claimed: Value = serde_json::from_slice(&notices[1].to_bytes()).unwrap();
        assert_eq!(foreign["state"], "foreign_attempt");
        assert_eq!(foreign["source_addr"], ip);
        assert_eq!(claimed["state"], "claimed");
        assert_eq!(claimed["source_addr"], ip);
    }
}

#[tokio::test]
async fn inconsistent_pending_claim_expires_and_ends_stream() {
    for missing in [
        "peer_pubkey_hex=NULL",
        "source=NULL",
        "source='not an address'",
    ] {
        let f = Fixture::new();
        let service = setup(&f);
        let id = pending(&f);
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                &format!("UPDATE qr_pairing_windows SET {missing} WHERE id=?1"),
                [id],
            )
            .unwrap();
        let mut bytes = Vec::new();
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            service.watch_loop(id, |notice| {
                bytes.push(notice);
                std::future::ready(true)
            }),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, HandlerOutcome::Streamed));
        assert_eq!(
            bytes,
            vec![
                br#"{"state":"expired","causes":[{"code":"pairing_failed","group":"defect"}]}"#
                    .to_vec()
            ]
        );
    }
}

#[test]
fn pending_claim_is_revalidated_after_first_notice() {
    for missing_peer in [true, false] {
        let mut row = window();
        let mut notices = Notices::default();
        assert!(matches!(
            notices.update(&row, vec![])[0],
            Notice::Claimed { .. }
        ));
        if missing_peer {
            row.peer = None;
        } else {
            row.source = None;
        }
        assert_eq!(notices.update(&row, vec![]), vec![Notice::Inconsistent]);
        assert!(notices.ended);
        assert!(notices.update(&row, vec![]).is_empty());
    }
}

#[test]
fn terminal_notices_end_once() {
    for (state, bytes) in [
        ("granted", r#"{"state":"granted"}"#),
        (
            "declined",
            r#"{"state":"declined","causes":[{"code":"pairing_declined","group":"permission","values":{"where":"unknown"}}]}"#,
        ),
        (
            "expired",
            r#"{"state":"expired","causes":[{"code":"code_expired","group":"input"}]}"#,
        ),
    ] {
        let mut row = window();
        row.state = state.into();
        let mut notices = Notices::default();
        assert_eq!(notices.update(&row, vec![])[0].to_bytes(), bytes.as_bytes());
        assert!(notices.ended);
        assert!(notices.update(&row, vec![]).is_empty());
    }
}

fn vector_path(name: &str) -> PathBuf {
    versioned_path("pairing-qr-watch", name)
}

fn versioned_path(version: &str, name: &str) -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(version)
        .join(name)
}

fn generated_vectors() -> String {
    vectors(1)
}

/// The cases of `pairing-qr-watch`. Version 2 adds a device that came over the
/// account's relay, and version 3 one that is paired here already.
fn vectors(version: u8) -> String {
    let mut cases = Vec::new();
    let mut add = |id: &str, row: &QrWindow, sources: Vec<String>| {
        let notices = Notices::default().update(row, sources);
        assert_eq!(notices.len(), 1, "one notice per vector");
        let bytes = if version >= 4 {
            notices[0].to_bytes()
        } else {
            serde_json::to_vec(&notices[0]).unwrap()
        };
        cases.push(json!({"id": id, "event_json": String::from_utf8(bytes).unwrap()}));
    };
    let mut row = window();
    for state in ["open", "granted", "declined", "expired"] {
        row.state = state.into();
        add(state, &row, vec![]);
    }
    row.state = "claimed".into();
    add("foreign_attempt", &row, vec!["192.0.2.9".into()]);
    add("foreign_attempt_ipv6", &row, vec!["2001:db8::9".into()]);
    row.state = "pending".into();
    add("claimed_name_present", &row, vec![]);
    row.name = None;
    add("claimed_name_null", &row, vec![]);
    row.name = Some("i\u{202e}Phone\n\u{1b}[31m \"\\".into());
    add("claimed_display_safe", &row, vec![]);
    row.name = Some("iPhone".into());
    row.source = Some("[2001:db8::8]:49153".into());
    add("claimed_ipv6", &row, vec![]);
    if version >= 2 {
        row.source = Some("relay".into());
        add("claimed_relay", &row, vec![]);
        row.state = "claimed".into();
        add("foreign_attempt_relay", &row, vec!["relay".into()]);
    }
    if version >= 3 {
        let mut row = window();
        row.already_paired = true;
        add("claimed_already_paired", &row, vec![]);
    }
    format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"cases": cases})).unwrap()
    )
}

#[test]
fn vectors_match_production_builder() {
    let generated = generated_vectors();
    let committed = std::fs::read_to_string(vector_path("events.json")).unwrap();
    assert_eq!(
        committed, generated,
        "regenerate with print_pairing_qr_watch_vectors"
    );
    let doc: Value = serde_json::from_str(&committed).unwrap();
    assert_eq!(doc["cases"].as_array().unwrap().len(), 10);
}

fn committed(version: &str) -> String {
    std::fs::read_to_string(versioned_path(version, "events.json"))
        .unwrap()
        .replace("\r\n", "\n")
}

/// Compares `version` with the production builder. It keeps every case of
/// `before` and adds `more`.
fn check_later_vectors(version: &str, generated: &str, before: &str, more: usize) {
    if let Some(output) = std::env::var_os("PAIRING_QR_WATCH_VECTOR_OUTPUT") {
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(PathBuf::from(output).join("events.json"), generated).unwrap();
        return;
    }
    assert_eq!(committed(version), generated);
    let cases = |text: &str| {
        let document: Value = serde_json::from_str(text).unwrap();
        document["cases"].as_array().unwrap().clone()
    };
    let (old, new) = (cases(&committed(before)), cases(generated));
    assert_eq!(new[..old.len()], old, "{version} only adds cases");
    assert_eq!(new.len(), old.len() + more);
}

#[test]
fn v2_vectors_match_production_builder() {
    check_later_vectors("pairing-qr-watch-v2", &vectors(2), "pairing-qr-watch", 2);
}

#[test]
fn v4_vectors_match_production_builder() {
    let generated = vectors(4);
    if let Some(output) = std::env::var_os("PAIRING_QR_WATCH_VECTOR_OUTPUT") {
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(PathBuf::from(output).join("events.json"), generated).unwrap();
    } else {
        assert_eq!(committed("pairing-qr-watch-v4"), generated);
    }
}

/// How `callosum.pairing_qr_confirm` ends for a new pairing: with a yes, with
/// wrong words, and with right words that granted nothing.
#[test]
fn v4_confirmation_replies_match_production_builder() {
    use crate::store::QrRefusal;
    let mut cases = Vec::new();
    let mut add = |id: &str, result, refusal: Option<QrRefusal>| {
        let reason = refusal.and_then(QrRefusal::reason);
        let HandlerOutcome::Response(body) =
            result_response(result, None, reason, refusal.map(confirmation_cause))
        else {
            panic!("{id} is a reply");
        };
        cases.push(json!({"id": id, "reply_json": String::from_utf8(body).unwrap()}));
    };
    add("granted", "granted", None);
    add("wrong_words", "mismatch", Some(QrRefusal::WrongWords));
    for refusal in [
        QrRefusal::NotAvailable,
        QrRefusal::DeviceChanged,
        QrRefusal::PairedOtherwise,
        QrRefusal::NotVerifiedPhone,
        QrRefusal::NoProof,
    ] {
        add(refusal.reason().unwrap(), "mismatch", Some(refusal));
    }
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"cases": cases})).unwrap()
    );
    if let Some(output) = std::env::var_os("PAIRING_QR_WATCH_VECTOR_OUTPUT") {
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(PathBuf::from(output).join("confirm.json"), generated).unwrap();
        return;
    }
    let committed =
        std::fs::read_to_string(versioned_path("pairing-qr-watch-v4", "confirm.json")).unwrap();
    assert_eq!(committed.replace("\r\n", "\n"), generated);
}

#[test]
fn vector_checksums() {
    for version in [
        "pairing-qr-watch",
        "pairing-qr-watch-v2",
        "pairing-qr-watch-v4",
    ] {
        check_vector_checksums(version);
    }
}

fn check_vector_checksums(version: &str) {
    let vector_path = |name: &str| versioned_path(version, name);
    let manifest = std::fs::read_to_string(vector_path("SHA256SUMS")).unwrap();
    let mut named = Vec::new();
    for line in manifest.lines() {
        let (digest, name) = line.split_once("  ").expect("sha256sum line format");
        let content = std::fs::read(vector_path(name)).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&content)), digest, "{name}");
        named.push(name);
    }
    named.sort_unstable();
    let mut on_disk: Vec<_> = std::fs::read_dir(vector_path(""))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "SHA256SUMS")
        .collect();
    on_disk.sort();
    assert_eq!(named, on_disk, "SHA256SUMS names every vector file");
}
