use super::*;
use crate::{
    removal_other::{items::item_name, ConfirmationStop},
    store::removal_other::RemovalOtherRefusal as Refusal,
};
use fed_core::identity::{CloudSigner, Ed25519Public, ProviderError};

#[path = "send_tests.rs"]
mod send_tests;

const CHALLENGE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";

struct Signer {
    source: Arc<SecretSource>,
    fail: Option<ProviderError>,
    calls: AtomicU64,
    public_reads: AtomicU64,
    held_public: Mutex<Option<HeldWrite>>,
}

impl CloudSigner for Signer {
    fn public_key(&self) -> Result<Ed25519Public, ProviderError> {
        self.public_reads.fetch_add(1, Ordering::Relaxed);
        wait_on_vault("public", &self.held_public);
        if self.fail == Some(ProviderError::Unavailable) {
            return Err(ProviderError::Unavailable);
        }
        CloudSigner::public_key(&self.source)
    }

    fn sign(&self, bytes: &[u8]) -> Result<fed_core::identity::Signature, ProviderError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail == Some(ProviderError::SigningFailed) {
            return Err(ProviderError::SigningFailed);
        }
        self.source.sign(bytes)
    }
}

impl Fixture {
    fn confirm_signer(&self, fail: Option<ProviderError>) -> Arc<Signer> {
        let signer = Arc::new(Signer {
            source: Arc::clone(&self.removal.secrets),
            fail,
            calls: AtomicU64::new(0),
            public_reads: AtomicU64::new(0),
            held_public: Mutex::new(None),
        });
        assert!(self.removal.confirm_signer.set(signer.clone()).is_ok());
        signer
    }

    async fn review(&self, id: u128) -> (StartInput, tokio::task::JoinHandle<()>, String, String) {
        let (input, task, challenge, _) = self.reach_challenge(id).await;
        let actor = self.removal.secrets.removal_other_actor().unwrap();
        let wire = removal_challenge(&actor.x25519_pubkey_hex, CHALLENGE, now_ms() + 30_000);
        let parsed: Value = serde_json::from_str(&wire).unwrap();
        respond(
            challenge,
            "200 OK",
            &format!("CK-Removal-Scope: entry\r\nCK-Removal-Entries: rendezvous:{TARGET}\r\n"),
            &wire,
        )
        .await;
        let reply = self.expect_state(&input, State::Review).await;
        (
            input,
            task,
            reply.review.unwrap(),
            parsed["transcript"].as_str().unwrap().to_owned(),
        )
    }

    fn body_name(&self, input: &StartInput) -> String {
        item_name(
            &input.id,
            &self.operation(input).claim.attempt_id,
            ItemKind::Body,
        )
    }

    async fn no_request(&self) {
        assert!(timeout(Duration::from_millis(40), self.service.accept())
            .await
            .is_err());
    }
}

#[tokio::test]
async fn removal_other_confirm_orders_errors_and_cancel_wins_before_reservation() {
    let f = Fixture::with_origin(true, true).await;
    let (input, task, value, _) = f.review(401).await;
    let signer = f.confirm_signer(None);
    let removal = &f.removal;
    let url = format!("ws://{}/v1/connect", f.service.local_addr().unwrap());
    let disabled = RemovalOther::new(
        false,
        Arc::clone(&removal.shared),
        Arc::clone(&removal.secrets),
        RemovalClient::new(&RendezvousConfig {
            control_url: url.clone(),
            relay_base_url: url,
            allow_insecure_relay: true,
            allow_insecure_enrollment: true,
        })
        .unwrap(),
        Arc::clone(&removal.renewal),
        Arc::clone(&removal.vault),
        Arc::clone(&removal.clock),
    );
    disabled.browser_reconcile_startup().unwrap();
    // A sign-in would end the operation, so only the stored account changes.
    let sql = rusqlite::Connection::open(f.root.join("store.db")).unwrap();
    let set_account = |account: Value| {
        let changed = sql.execute(
            "UPDATE fed_enrollment_state SET value_json = ?1 WHERE name = 'account_id'",
            [account.to_string()],
        );
        assert_eq!(changed.unwrap(), 1);
    };
    assert_eq!(
        disabled.confirm("other-app", &input.id, &value).await,
        Err(StateError::NotFound)
    );
    assert_eq!(
        disabled.confirm(APP, &input.id, "old-review").await,
        Err(StateError::Unavailable)
    );
    set_account(json!("not-the-token-account"));
    assert_eq!(
        disabled.confirm("other-app", &input.id, &value).await,
        Err(StateError::Unavailable)
    );
    set_account(json!(ACCOUNT));
    f.vault.unavailable_for_get.store(true, Ordering::Relaxed);
    removal.shared.roster.removal_other_connection_status(false);
    assert_eq!(
        removal.confirm("other-app", &input.id, &value).await,
        Err(StateError::NotFound)
    );
    assert_eq!(
        removal.confirm(APP, &input.id, "old-review").await,
        Err(StateError::ReviewChanged)
    );
    assert_eq!(
        removal.confirm(APP, &input.id, &value).await,
        Err(StateError::Unavailable)
    );
    f.vault.unavailable_for_get.store(false, Ordering::Relaxed);
    assert_eq!(
        removal.confirm(APP, &input.id, &value).await,
        Err(StateError::Unavailable)
    );
    assert_eq!(
        removal.state(APP, &input.id).await.unwrap().state,
        State::Review
    );

    f.mark_list_live();
    let (entered, release) = gate(".proof", &f.vault.held_read);
    let confirmation = tokio::spawn({
        let (removal, id, value) = (Arc::clone(removal), input.id.clone(), value.clone());
        async move { removal.confirm(APP, &id, &value).await }
    });
    timeout(WAIT, entered).await.unwrap().unwrap();
    assert_eq!(
        timeout(WAIT, removal.cancel(APP, &input.id))
            .await
            .unwrap()
            .unwrap()
            .state,
        State::Cancelled
    );
    release.send(()).unwrap();
    assert_eq!(
        timeout(WAIT, confirmation)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .state,
        State::Cancelled
    );
    assert_eq!(
        removal
            .confirm(APP, &input.id, "old-review")
            .await
            .unwrap()
            .state,
        State::Cancelled
    );
    assert_eq!(signer.calls.load(Ordering::Relaxed), 0);
    f.no_request().await;
    abort(task).await;
}

#[tokio::test]
async fn removal_other_confirm_saves_exact_bytes_once_even_if_the_route_ends_or_the_write_fails() {
    let f = Fixture::with_origin(true, true).await;
    let (input, task, value, transcript) = f.review(402).await;
    // Inspect the reserved body before recovery is allowed to mark it for sending.
    abort(task).await;
    let signer = f.confirm_signer(None);
    let removal = &f.removal;
    let (entered, release) = gate(".proof", &f.vault.held_read);
    let confirm = tokio::spawn({
        let (removal, id, value) = (Arc::clone(removal), input.id.clone(), value.clone());
        async move { removal.confirm(APP, &id, &value).await }
    });
    timeout(WAIT, entered).await.unwrap().unwrap();
    abort_confirmation(confirm).await;
    let (writing, allow_write) = gate(".body", &f.vault.held_write);
    *f.vault.failed_write.lock().unwrap() = Some((".body", false));
    release.send(()).unwrap();
    timeout(WAIT, writing).await.unwrap().unwrap();
    let reserved = f.operation(&input);
    let duplicate = timeout(WAIT, removal.confirm(APP, &input.id, &value))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(duplicate.state, State::Confirming);
    assert_eq!(
        removal.cancel(APP, &input.id).await.unwrap().state,
        State::Confirming
    );
    allow_write.send(()).unwrap();
    until(|| f.vault.failed_write.lock().unwrap().is_none()).await;

    timeout(WAIT, async {
        while f.operation(&input).revision == reserved.revision {
            f.clock.0.fetch_add(100, Ordering::Relaxed);
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let stored = f.operation(&input);
    assert!(matches!(stored.step, RemovalOtherStep::Confirming { .. }));
    let body = removal.read_confirmation_body(&stored).unwrap();
    let signature =
        hex::encode(CloudSigner::sign(&*removal.secrets, transcript.as_bytes()).unwrap());
    assert_eq!(
        body.expose().as_slice(),
        format!(r#"{{"challenge_id":"{CHALLENGE}","signature":"{signature}"}}"#).as_bytes()
    );
    assert_eq!(signer.calls.load(Ordering::Relaxed), 1);

    let name = f.body_name(&input);
    let item = f.vault.get(&name).unwrap();
    let noncanonical = format!(r#"{{ "challenge_id":"{CHALLENGE}","signature":"{signature}"}}"#);
    let version = f
        .vault
        .put(&name, noncanonical.as_bytes(), Some(item.version), false)
        .unwrap();
    assert!(matches!(
        removal.read_confirmation_body(&stored),
        Err(ConfirmationStop::RestartRequired)
    ));
    let invalid_signature = format!(
        r#"{{"challenge_id":"{CHALLENGE}","signature":"{}"}}"#,
        "00".repeat(64)
    );
    let version = f
        .vault
        .put(&name, invalid_signature.as_bytes(), Some(version), false)
        .unwrap();
    assert!(matches!(
        removal.read_confirmation_body(&stored),
        Err(ConfirmationStop::RestartRequired)
    ));
    f.vault
        .put(&name, body.expose(), Some(version), false)
        .unwrap();

    let sql = rusqlite::Connection::open(f.root.join("store.db")).unwrap();
    sql.execute(
        "DELETE FROM qr_account_devices WHERE peer_pubkey_hex = ?1",
        [TARGET],
    )
    .unwrap();
    let task = f.maintain();
    assert_eq!(
        f.expect_state(&input, State::Refused).await.reason,
        Some(Refusal::TargetChanged)
    );
    until(|| matches!(f.vault.get(&name), Err(VaultError::Absent))).await;
    f.no_request().await;
    abort(task).await;
}

async fn abort_confirmation(task: tokio::task::JoinHandle<Result<StateReply, StateError>>) {
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn removal_other_confirm_public_key_and_signer_failures_never_retry_the_signature() {
    for (id, failure, expected_calls) in [
        (403, ProviderError::Unavailable, 0),
        (404, ProviderError::SigningFailed, 1),
    ] {
        let f = Fixture::with_origin(true, true).await;
        let (input, task, value, _) = f.review(id).await;
        let signer = f.confirm_signer(Some(failure));
        let reply = f.removal.confirm(APP, &input.id, &value).await.unwrap();
        assert_eq!(reply.state, State::Confirming);
        assert_eq!(
            f.expect_state(&input, State::Refused).await.reason,
            Some(Refusal::RestartRequired)
        );
        assert_eq!(signer.public_reads.load(Ordering::Relaxed), 1);
        assert_eq!(signer.calls.load(Ordering::Relaxed), expected_calls);
        assert!(matches!(
            f.vault.get(&f.body_name(&input)),
            Err(VaultError::Absent)
        ));
        f.no_request().await;
        abort(task).await;
    }
}

#[tokio::test]
async fn removal_other_confirm_deadline_stops_the_signer_or_erases_a_late_write() {
    for (id, late_write) in [(405, false), (406, true)] {
        let f = Fixture::with_origin(true, true).await;
        let (input, task, value, _) = f.review(id).await;
        let signer = f.confirm_signer(None);
        let (entered, release) = if late_write {
            gate(".body", &f.vault.held_write)
        } else {
            gate("public", &signer.held_public)
        };
        assert_eq!(
            f.removal
                .confirm(APP, &input.id, &value)
                .await
                .unwrap()
                .state,
            State::Confirming
        );
        timeout(WAIT, entered).await.unwrap().unwrap();
        f.clock.0.store(31_000, Ordering::Relaxed);
        release.send(()).unwrap();
        f.expect_state(&input, State::Expired).await;
        assert_eq!(signer.calls.load(Ordering::Relaxed), u64::from(late_write));
        let name = f.body_name(&input);
        until(|| matches!(f.vault.get(&name), Err(VaultError::Absent))).await;
        f.no_request().await;
        abort(task).await;
    }
}

#[tokio::test]
async fn removal_other_later_challenge_cannot_change_generation_when_first_review_was_never_shown()
{
    let f = Fixture::with_origin(true, true).await;
    let (input, task, challenge, _) = f.reach_challenge(407).await;
    let actor = f.removal.secrets.removal_other_actor().unwrap();
    let headers = format!("CK-Removal-Scope: entry\r\nCK-Removal-Entries: rendezvous:{TARGET}\r\n");
    let deadline = now_ms() + 30_000;
    f.removal
        .shared
        .roster
        .removal_other_connection_status(false);
    respond(
        challenge,
        "200 OK",
        &headers,
        &removal_challenge(&actor.x25519_pubkey_hex, ACCOUNT, deadline),
    )
    .await;
    until(|| f.operation(&input).approval_generation.as_deref() == Some("7")).await;
    f.mark_list_live();
    f.clock.0.store(6_000, Ordering::Relaxed);
    let (next, _) = f.request(REMOVAL_CHALLENGE).await;
    respond(
        next,
        "200 OK",
        &headers,
        &removal_challenge_generation(&actor.x25519_pubkey_hex, CHALLENGE, deadline, "8"),
    )
    .await;
    assert_eq!(
        f.expect_state(&input, State::Refused).await.reason,
        Some(Refusal::TargetChanged)
    );
    assert_eq!(
        f.operation(&input).approval_generation.as_deref(),
        Some("7")
    );
    f.no_request().await;
    abort(task).await;
}
