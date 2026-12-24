use super::*;

#[derive(Debug, Clone)]
pub struct RequestedConnect {
    pub sent_at: Instant,
    pub seq: u64,
    /// The nonce this request offered. A `connect_accepted` answers exactly
    /// one request, so an accept carrying another nonce is stale and must not
    /// replace the peer's fresher candidates.
    pub offer_nonce: String,
}
#[derive(Default)]
pub struct SessionState {
    pub qr_binding: Option<String>,
    pub seq: u64,
    pub local_candidates: Vec<Candidate>,
    pub(super) self_row_echoes: SelfRowEchoes,
    /// Whether any registry row in this session matched this device's own key.
    /// Absence is the silent failure the `local_candidates` comment describes:
    /// the field stays empty for the whole session, every accept offers the peer
    /// nothing to dial, and no code path errors. Tracking it lets the snapshot
    /// boundary say so out loud.
    pub saw_self_row: bool,
    /// At most one capability update attempt per connection, including when the
    /// token already exists or the eight-token limit leaves no room to add it.
    pub capability_update_checked: bool,
    /// When to resend the current advertisement after the service refused one
    /// for a reason that may pass (`rate_limited`, `internal`).
    pub candidate_republish_at: Option<Instant>,
    pub ack_outbox_retry_at: Option<Instant>,
    pub requested: HashMap<PublicKey, RequestedConnect>,
    /// How many connect_requests in a row each peer has left unanswered in
    /// this session; it sets the delay before the next retry.
    pub unanswered_requests: HashMap<PublicKey, u32>,
    pub inflight_seq: HashMap<u64, PublicKey>,
    pub connect_retries: VecDeque<PublicKey>,
    pub connect_retry_set: HashSet<PublicKey>,
    pub connect_retry_due: HashMap<PublicKey, Instant>,
    pub retry_not_before: Option<Instant>,
    pub last_retry_sent_at: Option<Instant>,
    pub authoritative_peers: HashSet<PublicKey>,
    /// Peers that this device would ask for their addresses if they were
    /// paired. They ignore a request from an unpaired device, and each request
    /// counts against the sender's limit at the service.
    pub unasked_peers: HashSet<PublicKey>,
    pub server_cursor: ServerCursor,
    pub pending_candidates: HashMap<PublicKey, PendingCandidates>,
    /// Devices whose rows the parser cut from the registry snapshot being
    /// handled because their candidate lists exceed this build's caps. The
    /// rendezvous still lists them, so the snapshot must not withdraw them;
    /// see `RendezvousRuntime::apply_registry_snapshot_retaining`.
    pub dropped_snapshot_peers: HashSet<PublicKey>,
    /// Where the links that wait for a peer learn that it came online.
    pub(super) peers: Arc<PeerOnline>,
}

/// Own-row deltas do not echo the client sequence, so count outstanding updates.
#[derive(Default)]
pub(super) struct SelfRowEchoes {
    pending: Option<PendingSelfRowEchoes>,
}

struct PendingSelfRowEchoes {
    remaining: u64,
    last_sent_at: Instant,
}

impl SelfRowEchoes {
    pub(super) fn record_send(&mut self) {
        self.pending = Some(PendingSelfRowEchoes {
            remaining: self
                .pending
                .as_ref()
                .map_or(1, |echoes| echoes.remaining + 1),
            last_sent_at: Instant::now(),
        });
    }

    /// Returns true only when the last outstanding echo arrives.
    pub(super) fn acknowledge(&mut self) -> bool {
        let Some(echoes) = &mut self.pending else {
            return false;
        };
        echoes.remaining -= 1;
        if echoes.remaining != 0 {
            return false;
        }
        self.pending = None;
        true
    }

    pub(super) fn blocks_accept(&mut self) -> bool {
        let Some(echoes) = &self.pending else {
            return false;
        };
        if echoes.last_sent_at.elapsed() < SELF_ROW_ECHO_TIMEOUT {
            return true;
        }
        // A lost or refused update produces no delta. Discard all outstanding
        // echoes at the deadline so they cannot keep the accept queued.
        self.pending = None;
        tracing::debug!(target: "rdv-control",
            "self row echo bound fired; answering queued offer from the current mirror"
        );
        false
    }
}

pub struct PendingCandidates {
    pub candidates: Vec<Candidate>,
    pub offer_nonce: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameDigest {
    pub hash: blake3::Hash,
    pub len: usize,
}

impl FrameDigest {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            hash: blake3::hash(bytes),
            len: bytes.len(),
        }
    }
}

#[derive(Debug, Default)]
pub struct ServerCursor {
    /// Unset until the session's registry_snapshot barrier verifies.
    pub expected_next: Option<u64>,
    pub seen: HashMap<u64, FrameDigest>,
    pub seen_order: VecDeque<u64>,
    pub duplicate_count: u64,
}

impl ServerCursor {
    fn reset_seen(&mut self) {
        self.seen.clear();
        self.seen_order.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorAction {
    Process,
    Drop,
    Close,
}

impl SessionState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_connect_request(&mut self, peer: PublicKey, seq: u64, offer_nonce: String) {
        if let Some(previous) = self.requested.insert(
            peer,
            RequestedConnect {
                sent_at: Instant::now(),
                seq,
                offer_nonce,
            },
        ) {
            self.inflight_seq.remove(&previous.seq);
        }
        self.inflight_seq.insert(seq, peer);
    }

    pub fn clear_requested_peer(&mut self, peer: PublicKey) {
        if let Some(requested) = self.requested.remove(&peer) {
            self.inflight_seq.remove(&requested.seq);
        }
    }

    pub fn clear_requested_seq(&mut self, seq: u64) -> Option<PublicKey> {
        let peer = self.inflight_seq.get(&seq).copied()?;
        if self.requested.get(&peer).map(|request| request.seq) != Some(seq) {
            self.inflight_seq.remove(&seq);
            return None;
        }
        self.requested.remove(&peer);
        self.inflight_seq.remove(&seq);
        Some(peer)
    }

    pub fn earliest_requested_deadline(&self) -> Option<Instant> {
        self.requested
            .values()
            .map(|requested| {
                requested
                    .sent_at
                    .checked_add(REQUEST_RETRY_TTL)
                    .unwrap_or(requested.sent_at)
            })
            .min()
    }

    pub fn expire_requested_into_retries(&mut self, local_pubkey: PublicKey) {
        let now = Instant::now();
        let expired = self
            .requested
            .iter()
            .filter_map(|(peer, requested)| {
                (now.saturating_duration_since(requested.sent_at) >= REQUEST_RETRY_TTL)
                    .then_some((*peer, requested.seq))
            })
            .collect::<Vec<_>>();
        for (peer, seq) in expired {
            if self.requested.get(&peer).map(|requested| requested.seq) != Some(seq) {
                continue;
            }
            self.clear_requested_peer(peer);
            if lower_pubkey_initiates(local_pubkey, peer)
                && self.authoritative_peers.contains(&peer)
            {
                let unanswered = self.unanswered_requests.entry(peer).or_insert(0);
                *unanswered = unanswered.saturating_add(1);
                let delay = unanswered_request_retry_delay(*unanswered);
                let due = now.checked_add(delay).unwrap_or(now);
                self.enqueue_connect_retry(peer, due, false);
            }
        }
    }

    /// The peer answered, or its registry row changed, so the next request is
    /// worth sending without the delay its earlier silence earned. A retry
    /// already waiting out that delay is withdrawn so the caller can send at
    /// once; an outstanding request is left alone.
    pub fn forget_unanswered_requests(&mut self, peer: PublicKey) {
        if self.unanswered_requests.remove(&peer).is_some() && self.connect_retry_set.remove(&peer)
        {
            self.connect_retries.retain(|queued| *queued != peer);
            self.connect_retry_due.remove(&peer);
            self.recompute_retry_not_before();
        }
    }

    pub fn replace_authoritative_peers(&mut self, peers: HashSet<PublicKey>) {
        let removed = self
            .authoritative_peers
            .difference(&peers)
            .copied()
            .collect::<Vec<_>>();
        self.authoritative_peers = peers;
        for peer in removed {
            self.drop_connect_peer(peer);
        }
    }

    pub fn set_authoritative_peer(&mut self, peer: PublicKey, present: bool) {
        if present {
            self.authoritative_peers.insert(peer);
        } else {
            self.authoritative_peers.remove(&peer);
            self.drop_connect_peer(peer);
        }
    }

    pub fn clear_connect_state(&mut self, peer: PublicKey) {
        self.clear_requested_peer(peer);
        if self.connect_retry_set.remove(&peer) {
            self.connect_retries.retain(|queued| *queued != peer);
            self.connect_retry_due.remove(&peer);
            self.recompute_retry_not_before();
        }
    }

    pub fn drop_connect_peer(&mut self, peer: PublicKey) {
        self.clear_connect_state(peer);
        self.unanswered_requests.remove(&peer);
        self.pending_candidates.remove(&peer);
        self.unasked_peers.remove(&peer);
    }

    /// Take the peers that aren't paired any more out of the retry queue.
    pub fn set_unpaired_retries_aside(&mut self, paired: impl Fn(PublicKey) -> bool) {
        let unpaired = self
            .connect_retries
            .iter()
            .copied()
            .filter(|peer| !paired(*peer))
            .collect::<Vec<_>>();
        for peer in unpaired {
            self.clear_connect_state(peer);
            self.unanswered_requests.remove(&peer);
            self.unasked_peers.insert(peer);
        }
    }

    /// Queue a request to each peer that has been paired since its registry
    /// row came in.
    pub fn ask_newly_paired(&mut self, paired: impl Fn(PublicKey) -> bool) {
        let newly_paired = self
            .unasked_peers
            .iter()
            .copied()
            .filter(|peer| paired(*peer))
            .collect::<Vec<_>>();
        for peer in newly_paired {
            self.unasked_peers.remove(&peer);
            self.enqueue_connect_retry(peer, Instant::now(), false);
        }
    }

    pub fn enqueue_connect_retry(&mut self, peer: PublicKey, due: Instant, front: bool) {
        if self.connect_retry_set.contains(&peer) {
            self.connect_retry_due
                .entry(peer)
                .and_modify(|existing| *existing = (*existing).min(due));
            self.recompute_retry_not_before();
            return;
        }
        if self.connect_retry_set.len() >= MAX_CONNECT_RETRY_PEERS {
            tracing::warn!(target: "rdv-control", peer_id = %peer.fingerprint(), "dropping a connect_request retry because the session queue reached its roster bound");
            return;
        }
        self.connect_retry_set.insert(peer);
        self.connect_retry_due.insert(peer, due);
        if front {
            self.connect_retries.push_front(peer);
        } else {
            self.connect_retries.push_back(peer);
        }
        self.recompute_retry_not_before();
    }

    pub fn pop_connect_retry(&mut self) -> Option<(PublicKey, Instant)> {
        let peer = self.connect_retries.pop_front()?;
        self.connect_retry_set.remove(&peer);
        let due = self
            .connect_retry_due
            .remove(&peer)
            .unwrap_or_else(Instant::now);
        Some((peer, due))
    }

    pub fn recompute_retry_not_before(&mut self) {
        if self.connect_retries.is_empty() {
            self.retry_not_before = None;
            return;
        }
        let earliest_due = self
            .connect_retries
            .iter()
            .filter_map(|peer| self.connect_retry_due.get(peer).copied())
            .min()
            .unwrap_or_else(Instant::now);
        let pace_floor = self
            .last_retry_sent_at
            .and_then(|sent| sent.checked_add(CONNECT_RETRY_PACE))
            .unwrap_or(earliest_due);
        self.retry_not_before = Some(earliest_due.max(pace_floor));
    }

    pub fn next_seq(&mut self) -> Result<DecimalString, ControlError> {
        self.seq += 1;
        DecimalString::new(self.seq.to_string()).map_err(ControlError::Message)
    }

    pub fn observe_server_frame(
        &mut self,
        server_seq: Option<u64>,
        is_snapshot: bool,
        bytes: &[u8],
    ) -> CursorAction {
        // The rendezvous service sets `server_seq` on every signed payload it sends
        // (rdv-wire.md section 4). A payload without one is processed without
        // touching the cursor, so it cannot switch sequence checking off for
        // the frames after it.
        let Some(server_seq) = server_seq else {
            return CursorAction::Process;
        };

        let Some(expected) = self.server_cursor.expected_next else {
            // The first server_seq frame of a session must be the verified
            // registry_snapshot barrier. Anything else arrived ahead of the
            // state it depends on, so the session restarts for a fresh barrier
            // rather than acting on it.
            if !is_snapshot {
                tracing::warn!(target: "rdv-control", server_seq = server_seq, "rendezvous server_seq arrived before the registry_snapshot barrier; closing the control connection");
                return CursorAction::Close;
            }
            self.server_cursor.expected_next = Some(server_seq.saturating_add(1));
            self.remember_server_frame(server_seq, bytes);
            return CursorAction::Process;
        };

        // An exact redelivery of a frame already acted on is dropped before the
        // snapshot rule below, so a redelivered snapshot is not applied twice.
        if server_seq < expected
            && self.server_cursor.seen.get(&server_seq) == Some(&FrameDigest::from_bytes(bytes))
        {
            self.server_cursor.duplicate_count =
                self.server_cursor.duplicate_count.saturating_add(1);
            tracing::debug!(target: "rdv-control", server_seq = server_seq, duplicate_count = self.server_cursor.duplicate_count, "dropping an exact duplicate rendezvous server_seq");
            return CursorAction::Drop;
        }

        // A verified registry snapshot defines the sequence baseline for this
        // connection, even after a gap.
        if is_snapshot {
            self.server_cursor.expected_next = Some(server_seq.saturating_add(1));
            self.server_cursor.reset_seen();
            self.remember_server_frame(server_seq, bytes);
            return CursorAction::Process;
        }

        if server_seq == expected {
            self.server_cursor.expected_next = Some(expected.saturating_add(1));
            self.remember_server_frame(server_seq, bytes);
            return CursorAction::Process;
        }

        if server_seq < expected {
            self.server_cursor.duplicate_count =
                self.server_cursor.duplicate_count.saturating_add(1);
            if self.server_cursor.seen.contains_key(&server_seq) {
                tracing::error!(target: "rdv-control", server_seq = server_seq, "rendezvous server_seq carried different bytes on a repeated frame; closing the control connection");
                return CursorAction::Close;
            }
            tracing::debug!(target: "rdv-control", server_seq = server_seq, duplicate_count = self.server_cursor.duplicate_count, "dropping a regressed rendezvous server_seq");
            return CursorAction::Drop;
        }

        // Closing ends the session, so no frame past the gap is ever acted on;
        // the reconnect's barrier snapshot is the recovery.
        tracing::warn!(target: "rdv-control", expected = expected, server_seq = server_seq, "rendezvous server_seq gap; closing the control connection");
        CursorAction::Close
    }

    fn remember_server_frame(&mut self, server_seq: u64, bytes: &[u8]) {
        let previous = self
            .server_cursor
            .seen
            .insert(server_seq, FrameDigest::from_bytes(bytes));
        debug_assert!(
            previous.is_none(),
            "only new monotonic frames are remembered"
        );
        self.server_cursor.seen_order.push_back(server_seq);
        if self.server_cursor.seen_order.len() > SERVER_CURSOR_WINDOW {
            let oldest = self
                .server_cursor
                .seen_order
                .pop_front()
                .expect("cursor window exceeded only after an insertion");
            let removed = self.server_cursor.seen.remove(&oldest);
            debug_assert!(removed.is_some(), "cursor order and digest map must agree");
        }
    }
}
