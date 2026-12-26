use super::*;

#[tokio::test]
async fn source_limiter_does_not_spend_window_trials() {
    let f = Fixture::new();
    let id = f.open();
    let limits = TrialLimits::default();
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/responder.json"
    )).unwrap();
    let wrong = hex::decode(corpus["cases"][0]["message1"].as_str().unwrap()).unwrap();
    for attempt in 1..=20 {
        let (mut phone, mut responder) = tokio::io::duplex(4096);
        send_record(&mut phone, &wrong).await;
        let outcome = crate::qr_pairing::accept(
            &mut responder, &f.local, &[], f.store.clone(),
            "192.0.2.1:3".parse().unwrap(), &limits,
        ).await;
        let Err(crate::qr_pairing::AcceptError::Refused { counter }) = outcome else {
            panic!("garbage must be refused");
        };
        assert_eq!(counter, (attempt <= 6).then_some((id, attempt)),
            "source-limited dummy trials must not spend the window");
    }
    // Counter writes are deferred, so a fresh source must see the in-memory six.
    let (mut phone, mut responder) = tokio::io::duplex(4096);
    send_record(&mut phone, &wrong).await;
    let result = crate::qr_pairing::accept(
        &mut responder, &f.local, &[], f.store.clone(),
        "192.0.2.2:3".parse().unwrap(), &limits,
    ).await;
    assert!(matches!(result, Err(crate::qr_pairing::AcceptError::Refused {
        counter: Some((window, 7))
    }) if window == id));
}

#[test]
fn public_binding_errors_preserve_windows_and_account_devices() {
    let f = Fixture::new();
    let id = f.open();
    f.store.set_enrollment_field("account_signing_key", &serde_json::json!("corrupt public pin")).unwrap();
    assert!(qr_cli_window(&f.path, id, now_ms()).is_err(),
        "invalid public binding state must propagate, not erase account state");
    assert!(f.store.qr_trial_window(now_ms()).is_err());
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    let state: (String, Vec<u8>) = conn.query_row(
        "SELECT state, psk FROM qr_pairing_windows WHERE id = ?1", [id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_eq!(state.0, "open");
    assert_ne!(state.1, vec![0; 32]);
    for table in ["qr_account_snapshot", "qr_account_devices"] {
        let count: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0)).unwrap();
        assert_eq!(count, 1, "public binding failure must preserve {table}");
    }
    f.change_account("account-a", "11");
    assert_eq!(f.row(id).state, "open");
    f.clear_account_binding();
    assert_eq!(f.row(id).state, "expired", "a missing public account binding still unbinds");
}

#[tokio::test]
async fn global_limiter_does_not_spend_window_trials() {
    let f = Fixture::new();
    f.open();
    let limits = TrialLimits::default();
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/responder.json"
    )).unwrap();
    let wrong = hex::decode(corpus["cases"][0]["message1"].as_str().unwrap()).unwrap();
    for source in 0..256u16 {
        let (mut phone, mut responder) = tokio::io::duplex(4096);
        send_record(&mut phone, &wrong).await;
        let _ = crate::qr_pairing::accept(
            &mut responder, &f.local, &[], f.store.clone(),
            format!("192.0.{}.{}:3", source / 256, source % 256).parse().unwrap(), &limits,
        ).await;
    }
    let id = f.open();
    let (mut phone, mut responder) = tokio::io::duplex(4096);
    send_record(&mut phone, &wrong).await;
    let outcome = crate::qr_pairing::accept(
        &mut responder, &f.local, &[], f.store.clone(),
        "192.0.2.1:3".parse().unwrap(), &limits,
    ).await;
    assert!(matches!(outcome, Err(crate::qr_pairing::AcceptError::Refused { counter: None })),
        "globally limited dummy trials must not spend the new window");
    assert_eq!(f.row(id).failed_trials, 0);
}
