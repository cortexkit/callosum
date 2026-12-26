use super::*;
use fed_core::rdv::DecimalString;

const TEST_PIPE_ID: &str = "01JTESTREAYZPJPE0000000000";

fn ticket_for(
    pipe_id: &str,
    relay_url: &str,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> RelayGrantTicket {
    let peer = DeviceKeypair::generate().unwrap();
    let relay_base_url = relay_url
        .split("/v1/pipe/")
        .next()
        .unwrap_or("ws://relay.example")
        .to_string();
    crate::rdv_relay::relay_ticket_for_test(
        "test-account".to_string(),
        relay_base_url,
        true,
        RelayGrant {
            of_seq: None,
            server_seq: DecimalString::new("1").unwrap(),
            pipe_id: pipe_id.to_string(),
            relay_url: relay_url.to_string(),
            pipe_token: "dGVzdC10b2tlbg".to_string(),
            side: PipeSide::A,
            peer: peer.public().to_hex(),
            issued_at_ms: DecimalString::new(issued_at_ms.to_string()).unwrap(),
            expires_at_ms: DecimalString::new(expires_at_ms.to_string()).unwrap(),
        },
    )
}

#[test]
fn relay_grant_deadline_uses_service_lifetime_not_local_expiry() {
    let issued_at_ms = 1_700_000_000_000;
    let expires_at_ms = issued_at_ms + 60_000;
    let local_now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    assert!(
        expires_at_ms < local_now_ms,
        "fixture expiry must be old locally"
    );

    let ticket = ticket_for(
        TEST_PIPE_ID,
        &format!("ws://relay.example/v1/pipe/{TEST_PIPE_ID}"),
        issued_at_ms,
        expires_at_ms,
    );
    let received_at = ticket.receipt().received_at();
    let deadline = relay_setup_deadline(&ticket);
    assert!(
        deadline.is_ok(),
        "the service must judge an old grant expiry, got {deadline:?}"
    );
    assert_eq!(deadline.unwrap(), received_at + Duration::from_secs(60));
}

#[test]
fn relay_websocket_limits_match_the_largest_fed_wire_record() {
    let expected = Some(MAX_NOISE_MESSAGE + 4);
    let config = relay_websocket_config();
    assert_eq!(config.max_message_size, expected);
    assert_eq!(config.max_frame_size, expected);
}

#[test]
fn relay_pipe_url_rejects_ungranted_paths_and_non_ulid_pipe_ids() {
    let issued_at_ms = 1_700_000_000_000;
    let expires_at_ms = issued_at_ms + 60_000;
    let wrong_path = ticket_for(
        TEST_PIPE_ID,
        "ws://relay.example/v1/pipe/01JTESTREAYZPJPE0000000001",
        issued_at_ms,
        expires_at_ms,
    );
    let wrong_path_result = relay_pipe_url(&wrong_path);
    assert!(
        matches!(
            &wrong_path_result,
            Err(RelayDialError::BadGrant(message))
                if message == "relay_url path does not match the granted pipe"
        ),
        "wrong granted path should be rejected, got {wrong_path_result:?}"
    );

    let invalid_pipe_id = "01ITESTREAYZPJPE0000000000";
    let invalid_id = ticket_for(
        invalid_pipe_id,
        &format!("ws://relay.example/v1/pipe/{invalid_pipe_id}"),
        issued_at_ms,
        expires_at_ms,
    );
    assert!(
        matches!(
            relay_pipe_url(&invalid_id),
            Err(RelayDialError::BadGrant(message)) if message == "pipe_id must be a valid ULID"
        ),
        "an invalid ULID must be rejected"
    );
}

#[test]
fn relay_pop_deadline_starts_at_websocket_upgrade() {
    let websocket_opened_at = Instant::now() - Duration::from_secs(4);
    let grant_deadline = websocket_opened_at + Duration::from_secs(60);
    assert_eq!(
        relay_pop_deadline(grant_deadline, websocket_opened_at),
        websocket_opened_at + RELAY_POP_TIMEOUT,
        "challenge and proof-send stages share the deadline from upgrade"
    );
}

#[test]
fn relay_connect_timeout_is_longer_but_remains_grant_bounded() {
    assert_eq!(
        RELAY_CONNECT_TIMEOUT,
        Duration::from_secs(10),
        "relay connection gets a ten-second budget"
    );
    let started_at = Instant::now();
    let grant_deadline = started_at + Duration::from_secs(2);
    assert_eq!(
        setup_stage_deadline(grant_deadline, started_at, RELAY_CONNECT_TIMEOUT),
        grant_deadline,
        "the longer connect budget must not outlive the relay grant deadline"
    );
}
