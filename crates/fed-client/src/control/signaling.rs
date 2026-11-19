use super::*;

pub async fn send_connect_request<W>(
    ws: &mut W,
    state: &mut SessionState,
    peer: PublicKey,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let seq = state.next_seq()?;
    let seq_number = state.seq;
    let offer_nonce = mint_offer_nonce();
    let request = ClientMessage::ConnectRequest(ConnectRequest {
        seq,
        to: peer.to_hex(),
        offer_nonce: offer_nonce.clone(),
    });
    state.record_connect_request(peer, seq_number, offer_nonce);
    if let Err(error) = send_client_message(ws, &request).await {
        state.clear_requested_seq(seq_number);
        return Err(error);
    }
    Ok(())
}

pub async fn send_next_connect_retry<W>(
    ws: &mut W,
    local_pubkey: PublicKey,
    state: &mut SessionState,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let Some((peer, due)) = state.pop_connect_retry() else {
        state.retry_not_before = None;
        return Ok(());
    };
    let now = Instant::now();
    if due > now {
        state.enqueue_connect_retry(peer, due, false);
        return Ok(());
    }
    if !lower_pubkey_initiates(local_pubkey, peer)
        || !state.authoritative_peers.contains(&peer)
        || state.requested.contains_key(&peer)
    {
        state.recompute_retry_not_before();
        if !state.connect_retries.is_empty() {
            let pace_floor = state
                .last_retry_sent_at
                .and_then(|sent| sent.checked_add(CONNECT_RETRY_PACE))
                .unwrap_or(now);
            state.retry_not_before = Some(now.max(pace_floor));
        }
        return Ok(());
    }

    if let Err(error) = send_connect_request(ws, state, peer).await {
        let retry_at = Instant::now()
            .checked_add(CONNECT_RETRY_PACE)
            .unwrap_or_else(Instant::now);
        state.enqueue_connect_retry(peer, retry_at, true);
        return Err(error);
    }
    state.last_retry_sent_at = Some(Instant::now());
    state.recompute_retry_not_before();
    Ok(())
}
/// The rendezvous refuses a candidate_update only with `bad_request`, which a
/// resend cannot fix. `rate_limited` and `internal` would pass with time, so
/// they keep the session and resend instead of reconnecting.
pub fn candidate_update_refusal_is_transient(code: &str) -> bool {
    matches!(code, "rate_limited" | "internal")
}
/// One retry pass over candidate handoffs still waiting for a full peer control
/// channel. A peer whose channel is still full is skipped without touching the
/// store. Otherwise authority (the roster row and, for an unverified peer, the
/// pairing window) is re-read immediately before a non-blocking send, so a
/// window that closed or a trust downgrade made since the offer still drops the
/// candidates. A send that finds the channel full again leaves them pending.
pub async fn retry_pending_candidates<W, H: ControlHooks>(
    ws: &mut W,
    host: &H,
    state: &mut SessionState,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let peers = state.pending_candidates.keys().copied().collect::<Vec<_>>();
    for peer in peers {
        if !host.live_candidates_send_ready(peer) {
            continue;
        }
        if !host.candidate_exchange_allowed(peer, false).await {
            state.drop_connect_peer(peer);
            continue;
        }
        flush_pending_candidates(ws, host, state, peer).await?;
    }
    Ok(())
}
pub fn queue_pending_candidates(
    state: &mut SessionState,
    peer: PublicKey,
    candidates: Vec<Candidate>,
    offer_nonce: Option<String>,
) -> Result<(), ControlError> {
    if !state.pending_candidates.contains_key(&peer)
        && state.pending_candidates.len() >= MAX_CONNECT_RETRY_PEERS
    {
        return Err(ControlError::Protocol(
            "pending candidate handoffs reached the roster bound; reconnecting".into(),
        ));
    }
    // Only the latest set matters. Keep it in this session until handoff succeeds;
    // never acknowledge an offer just because it was saved here.
    state.pending_candidates.insert(
        peer,
        PendingCandidates {
            candidates,
            offer_nonce,
        },
    );
    Ok(())
}

pub async fn flush_pending_candidates<W, H: ControlHooks>(
    ws: &mut W,
    host: &H,
    state: &mut SessionState,
    peer: PublicKey,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let Some(pending) = state.pending_candidates.get(&peer) else {
        return Ok(());
    };
    // While a `candidate_update` is in flight, the mirror still holds the
    // pre-update row, but the cloud has already re-stamped every entry of the
    // new row (generation and expiry), so no pre-update entry is byte-equal
    // to the current row anymore. An accept must stay queued until the echo
    // arrives as an own-row delta; the sequenced stream delivers it after the
    // cloud applied the update. Past the echo bound a lost echo must not stall
    // accepts, so the queued accept proceeds from the mirror if the echo is
    // lost. Handoffs without an offer nonce
    // carry only the peer's candidates and are never queued here.
    if pending.offer_nonce.is_some() {
        if let Some(sent_at) = state.self_row_in_flight_since {
            if Instant::now().saturating_duration_since(sent_at) >= SELF_ROW_ECHO_TIMEOUT {
                state.self_row_in_flight_since = None;
                tracing::debug!(target: "rdv-control",
                    "self row echo bound fired; answering queued offer from the current mirror"
                );
            } else {
                return Ok(());
            }
        }
    }
    // Poll the real bounded channel once. Dropping a pending Tokio send is
    // cancellation-safe, and the retained set is retried after authority checks.
    if !host.try_live_candidates(peer, pending.candidates.clone()) {
        return Ok(());
    }
    let pending = state
        .pending_candidates
        .remove(&peer)
        .expect("handoff still pending");
    if let Some(offer_nonce) = pending.offer_nonce {
        // The mirror (`state.local_candidates`) is populated ONLY by our own
        // row in `apply_registry_row`. While no update is in flight it is the
        // cloud's current row; while one is in flight the offer stayed queued
        // above until the echo replaced it, so it is the echoed row here.
        let accept = ClientMessage::ConnectAccept(ConnectAccept {
            seq: state.next_seq()?,
            offer_nonce,
            candidates: state.local_candidates.clone(),
        });
        send_client_message(ws, &accept).await?;
    } else {
        state.clear_connect_state(peer);
    }
    Ok(())
}
/// Sends a candidate set produced by the single local publication gate and
/// returns how many candidates it carried for connection logging.
pub async fn send_candidate_update<W, C: CandidateAdvertisement>(
    ws: &mut W,
    state: &mut SessionState,
    candidates: &C,
) -> Result<usize, ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let (listen_port, lan, public) = candidates.advertisement();
    let found_lan = lan.len();
    let found_public = public.len();
    let lan_candidates = lan
        .iter()
        .take(MAX_LAN_CANDIDATES)
        .cloned()
        .collect::<Vec<_>>();
    let public_candidates = public
        .iter()
        .take(MAX_PUBLIC_CANDIDATES)
        .cloned()
        .collect::<Vec<_>>();
    if found_lan != lan_candidates.len() || found_public != public_candidates.len() {
        tracing::warn!(target: "rdv-control",
            "truncated local candidate advertisement: found {found_lan} lan and {found_public} public candidates; sent {} lan and {} public",
            lan_candidates.len(),
            public_candidates.len()
        );
    }
    // Log what was sent separately from the signed registry echo. The service
    // may accept a different set, and this outgoing advertisement is not saved.
    tracing::debug!(target: "rdv-control",
        "publishing candidate advertisement: port {listen_port}, {} lan, {} public",
        lan_candidates.len(),
        public_candidates.len()
    );
    // Build address lists only when trace logging is enabled for this target.
    if tracing::enabled!(target: "rdv-control", tracing::Level::TRACE) {
        tracing::trace!(target: "rdv-control",
            "candidate advertisement addresses: lan {:?}, public {:?}",
            lan_candidates
                .iter()
                .map(|candidate| candidate.addr.as_str())
                .collect::<Vec<_>>(),
            public_candidates
                .iter()
                .map(|candidate| candidate.addr.as_str())
                .collect::<Vec<_>>()
        );
    }
    let update = ClientMessage::CandidateUpdate(CandidateUpdate {
        seq: state.next_seq()?,
        listen_port: DecimalString::new(listen_port.to_string()).map_err(ControlError::Message)?,
        lan_candidates,
        public_candidates,
    });
    let ClientMessage::CandidateUpdate(ref sent) = update else {
        unreachable!("candidate update was just constructed")
    };
    let advertised = sent.lan_candidates.len() + sent.public_candidates.len();
    send_client_message(ws, &update).await?;
    // Mark the self row as in flight. The cloud re-stamps every entry on
    // each update, so until the sequenced echo arrives as an own-row delta,
    // offer-triggered accepts stay queued in `flush_pending_candidates`.
    state.self_row_in_flight_since = Some(Instant::now());
    // Any advertisement sent supersedes a resend still waiting on a refusal.
    state.candidate_republish_at = None;
    Ok(advertised)
}
pub fn mint_offer_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}

pub fn lower_pubkey_initiates(local: PublicKey, peer: PublicKey) -> bool {
    fed_core::rdv::lower_pubkey_initiates(local, peer)
}

/// The delay before retrying a connect_request a peer has now left unanswered
/// `unanswered` times in a row. The first retry follows the request's expiry
/// at once, as a single lost offer is common; later ones wait twice as long
/// each time, up to the cap.
pub fn unanswered_request_retry_delay(unanswered: u32) -> Duration {
    if unanswered <= 1 {
        return Duration::ZERO;
    }
    let doublings = (unanswered - 2).min(16);
    REQUEST_RETRY_TTL
        .saturating_mul(1 << doublings)
        .min(UNANSWERED_REQUEST_BACKOFF_CAP)
}
