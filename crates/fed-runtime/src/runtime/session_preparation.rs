use super::*;
use crate::store::{EffectiveHubChoice, HubHelloSnapshot, IntroducedMachine, RemotePairPermission};
use fed_core::{
    frame::{HubAnnouncement, LetsYouAdd},
    session::{HelloError, HelloWriteFence},
};

pub(super) fn pairing_classes(permission: RemotePairPermission) -> LetsYouAdd {
    LetsYouAdd {
        app: permission.app,
        computer: permission.computer,
        phone: permission.phone,
    }
}

#[derive(Debug)]
pub(super) struct PreparedLocalHello {
    pub(super) announcement: HelloAnnouncement,
    hub_attempt: Option<HubHelloAttempt>,
    omitted_hub: Option<HubHelloAttempt>,
}

fn projected_hub(
    snapshot: HubHelloSnapshot,
    own: &str,
    peer: &str,
) -> (Option<HubAnnouncement>, bool) {
    match snapshot.role.choice {
        EffectiveHubChoice::Detached(_) => (None, true),
        EffectiveHubChoice::Shared(hub) => {
            let hub = hub.and_then(|mut hub| {
                let chosen = hub.choice.fingerprint.as_deref();
                if snapshot.outbound_suppressed
                    && (chosen.is_none() || (chosen != Some(peer) && !snapshot.aligned))
                {
                    return None;
                }
                // Only the hub computer vouches for its own TLS identity.
                if chosen != Some(own) {
                    hub.pin = None;
                }
                Some(hub)
            });
            (hub, false)
        }
    }
}

fn hello_attempt(snapshot: &HubHelloSnapshot) -> HubHelloAttempt {
    HubHelloAttempt {
        role_revision: snapshot.role.role_revision,
        pairing: snapshot.pairing,
    }
}

pub(super) fn check_tracked_hub_alignment(
    shared: &Shared,
    peer: PublicKey,
    attempt: HubHelloAttempt,
) {
    let own = shared.keypair.public().fingerprint();
    if shared
        .store
        .hub_hello_snapshot(&own, peer)
        .is_ok_and(|snapshot| {
            snapshot.outbound_suppressed
                && snapshot.aligned
                && hello_attempt(&snapshot) == attempt
                && snapshot.role.fingerprint().is_some()
        })
    {
        shared
            .health
            .own_record_sessions()
            .hub_peer_aligned(peer, attempt);
    }
}

pub(super) struct SettledHelloLog(Arc<PeerAdmission>);

impl SettledHelloLog {
    fn new(admission: &Arc<PeerAdmission>) -> Self {
        admission
            .settled_hellos_for_logging
            .fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(admission))
    }
}

impl Drop for SettledHelloLog {
    fn drop(&mut self) {
        self.0
            .settled_hellos_for_logging
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl SessionPreparation {
    fn peer(&self) -> &Peer {
        &self.peer
    }

    #[cfg(test)]
    async fn wait_before_hello(&self) {
        let wait = self
            .before_hello
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(wait) = wait {
            let _ = wait.entered.send(());
            let _ = wait.release.await;
        }
    }

    /// This machine's hello identity fields toward this peer: its machine id
    /// when the daemon supplied one, the version it holds of each of the
    /// peer's kinds (read through the one accessor), and its own keys, less
    /// each kind this peer has echoed at a version above the one served, since
    /// that peer already holds a newer key than this vault can produce. Only a
    /// computer peer receives the key maps.
    pub(super) async fn local_announcement(
        &self,
    ) -> Result<Result<PreparedLocalHello, StoreError>, crate::blocking::BlockingTaskFailed> {
        let shared = Arc::clone(&self.shared);
        let peer = self.peer().clone();
        let admission = Arc::clone(&self.admission);
        run_blocking("hello identity read", move || {
            Self::build_local_announcement(&shared, &peer, &admission)
        })
        .await
    }

    fn build_local_announcement(
        shared: &Shared,
        peer: &Peer,
        admission: &PeerAdmission,
    ) -> Result<PreparedLocalHello, StoreError> {
        let machine_id = match shared.store.machine_id() {
            Ok(id) => id.map(|id| id.as_str().to_string()),
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                    name = %peer.name, %error,
                    "could not read this machine's id; the hello to a peer omits it");
                None
            }
        };
        // Phones do not read key records. Use the session's current roster
        // snapshot, as session rotation does, without another store lookup.
        if admission
            .roster_entry()
            .and_then(|entry| entry.device_class)
            != Some(DeviceClass::Computer)
        {
            return Ok(PreparedLocalHello {
                announcement: HelloAnnouncement {
                    machine_id,
                    ..HelloAnnouncement::default()
                },
                hub_attempt: None,
                omitted_hub: None,
            });
        }
        // The stored record is bounded exactly as a hello's is, so its kinds
        // and versions always fit a `key_record_seen`.
        let key_record_seen = serve_peer_keys(&shared.store, peer.public_key, admission)
            .and_then(|keys| keys.key_record)
            .and_then(|record| {
                KeyRecordSeen::new(
                    record
                        .keys()
                        .iter()
                        .map(|(kind, key)| (kind.clone(), key.version)),
                )
                .ok()
            });
        let fingerprint = peer.public_key.fingerprint();
        let key_record = shared.health.own_key_record().and_then(|record| {
            record.retain(|kind, key| {
                !shared
                    .health
                    .withholds_key_from(&fingerprint, kind, key.version)
            })
        });
        let own = shared.keypair.public().fingerprint();
        let snapshot = shared.store.hub_hello_snapshot(&own, peer.public_key)?;
        let hub_attempt = Some(hello_attempt(&snapshot));
        let suppressed = snapshot.outbound_suppressed;
        let lets_you_add = snapshot.pairing_permission.map(pairing_classes);
        let (hub, hub_detached) = projected_hub(snapshot, &own, &fingerprint);
        let omitted_hub = if suppressed && hub.is_none() && !hub_detached {
            hub_attempt
        } else {
            None
        };
        Ok(PreparedLocalHello {
            announcement: HelloAnnouncement {
                machine_id,
                key_record,
                key_record_seen,
                hub,
                hub_detached,
                lets_you_add,
            },
            hub_attempt,
            omitted_hub,
        })
    }

    async fn check_hello_before_send(
        &self,
        prepared: &PreparedLocalHello,
        pre_noise: HubHelloAttempt,
    ) -> Result<Option<HelloWriteFence>, HelloError> {
        let Some(built_with) = prepared.hub_attempt else {
            // Noncomputer hellos carry no hub facts.
            return Ok(None);
        };
        let store = Arc::clone(&self.shared.store);
        let own = self.shared.keypair.public().fingerprint();
        let peer = self.peer().public_key;
        let (revision, snapshot) = run_blocking("hub hello before send", move || {
            // A commit during or after the read must invalidate the first-byte poll.
            let revision = store.hub_hello_revision()?;
            Some((revision, store.hub_hello_snapshot(&own, peer).ok()?))
        })
        .await
        .ok()
        .flatten()
        .ok_or(HelloError::StaleAnnouncement)?;
        let current = hello_attempt(&snapshot);
        let lets_you_add = snapshot.pairing_permission.map(pairing_classes);
        let own = self.shared.keypair.public().fingerprint();
        let (hub, detached) = projected_hub(snapshot, &own, &peer.fingerprint());
        if current != built_with
            || current != pre_noise
            || hub != prepared.announcement.hub
            || detached != prepared.announcement.hub_detached
            || lets_you_add != prepared.announcement.lets_you_add
        {
            return Err(HelloError::StaleAnnouncement);
        }
        let store = Arc::clone(&self.shared.store);
        // The offline CLI can remove this pairing after the read without
        // advancing the process revision. It cannot change the shared choice,
        // and the already prepared hello carries only what this peer could see.
        Ok(Some(Box::new(move |poll| {
            store.if_hub_hello_revision(revision, poll)
        })))
    }

    /// Act on the peer's hello identity fields: its echo, then its machine id
    /// and keys through the session writer. A contradiction is reported on
    /// health without refusing the session; a worker panic refuses preparation
    /// because a panic could leave stored facts and reported health out of sync.
    async fn record_peer_announcement(
        &self,
        captured_ceremony_counter: Option<i64>,
        hub_attempt: HubHelloAttempt,
        announced: &HelloAnnouncement,
    ) -> Result<(), crate::blocking::BlockingTaskFailed> {
        let shared = Arc::clone(&self.shared);
        let peer = self.peer().clone();
        let admission = Arc::clone(&self.admission);
        let announced = announced.clone();
        run_blocking("peer hello facts publication", move || {
            Self::record_peer_announcement_blocking(
                &shared,
                &peer,
                &admission,
                captured_ceremony_counter,
                hub_attempt,
                &announced,
            )
        })
        .await
    }

    /// The first ordinary hello of a computer that another one introduced must
    /// carry the machine id that it was introduced with. If it carries another
    /// one, the pairing ends here, before the computer gets a catalog or a
    /// share. If it carries none, or the store can't be read, the session is
    /// refused and the next one checks again. Until the id has come, no other
    /// kind of session is served either.
    ///
    /// The error is the code and the message of the goodbye.
    async fn introduced_machine_admitted(
        &self,
        negotiated: &NegotiatedSession,
    ) -> Result<(), (&'static str, &'static str)> {
        const TRY_AGAIN: (&str, &str) = (
            MACHINE_UNPROVEN_BYE,
            "this computer hasn't named the machine id yet that it was introduced with; try again later",
        );
        let store = Arc::clone(&self.shared.store);
        let peer = self.peer().public_key;
        let ordinary = negotiated.peer_session_kind == fed_core::share::SessionKind::Ordinary;
        let announced = negotiated.peer_announcement.machine_id.clone();
        let checked = run_blocking("machine id of an introduced computer", move || {
            if !store.introduced_machine_unproven(peer)? {
                return Ok(IntroducedMachine::Proven);
            }
            if !ordinary {
                return Ok(IntroducedMachine::Missing);
            }
            let machine =
                store.introduced_machine_check(peer, announced.as_deref(), unix_now_ms())?;
            if machine == IntroducedMachine::Another {
                store.end_introduced_pairing(peer)?;
            }
            Ok::<_, StoreError>(machine)
        })
        .await;
        match checked {
            Ok(Ok(IntroducedMachine::Proven)) => Ok(()),
            Ok(Ok(IntroducedMachine::Missing)) => {
                tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(),
                    name = %self.peer().name,
                    "refusing a session with an introduced computer: it hasn't named its machine id yet");
                Err(TRY_AGAIN)
            }
            Ok(Ok(IntroducedMachine::Another)) => {
                tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(),
                    name = %self.peer().name,
                    "unpaired an introduced computer: it named another machine id than the computer that introduced it");
                self.shared
                    .store
                    .management_signals
                    .notify_device_configuration();
                Err((
                    "fed_goodbye",
                    "this computer isn't the one that was introduced",
                ))
            }
            Ok(Err(error)) => {
                tracing::error!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                    "could not check the machine id of an introduced computer; refusing the session");
                Err(TRY_AGAIN)
            }
            Err(_) => Err(TRY_AGAIN),
        }
    }

    pub(super) fn record_peer_announcement_blocking(
        shared: &Shared,
        peer: &Peer,
        admission: &PeerAdmission,
        captured_ceremony_counter: Option<i64>,
        hub_attempt: HubHelloAttempt,
        announced: &HelloAnnouncement,
    ) {
        let fingerprint = peer.public_key.fingerprint();
        // An app never receives a record, so its echo cannot say anything
        // about our key versions. Unverified peers' echoes do not count either.
        if admission.effective_verified()
            && admission
                .roster_entry()
                .and_then(|entry| entry.device_class)
                != Some(DeviceClass::App)
        {
            let own = shared.health.own_key_record();
            if let Some(echoed) = &announced.key_record_seen {
                for (kind, version) in echoed.versions() {
                    // A kind this machine serves nothing of is not compared:
                    // see `observe_key_record_echo`.
                    let served = own
                        .as_ref()
                        .and_then(|own| own.get(kind))
                        .map(|key| key.version);
                    if let Some(served) = served.filter(|served| *version > *served) {
                        tracing::warn!(target: "runtime", peer_id = %fingerprint, name = %peer.name,
                            key_kind = %kind, seen_version = version, served_version = served,
                            "a peer holds a version of one of this machine's keys above the version this machine serves; withholding that key from the peer from its next session");
                    }
                }
            }
            shared.health.observe_key_record_echo(
                &fingerprint,
                &peer.name,
                announced.key_record_seen.as_ref(),
                own.as_ref(),
            );
        }
        let Some(captured) = captured_ceremony_counter else {
            return;
        };
        match shared.store.record_session_facts(
            peer.public_key,
            captured,
            hub_attempt,
            announced,
            unix_now_ms(),
        ) {
            Ok(SessionFactsOutcome::Applied {
                name_conflict,
                keys,
                hub_announcement_changed,
                hub_peer_aligned,
                remote_hub_change,
                ..
            }) => {
                if hub_announcement_changed {
                    shared.health.own_record_sessions().record_changed();
                } else if hub_peer_aligned {
                    shared
                        .health
                        .own_record_sessions()
                        .hub_peer_aligned(peer.public_key, hub_attempt);
                }
                if let Some(choice) = remote_hub_change {
                    super::hub_notice::spawn(shared, peer, choice);
                }
                if let Some(conflict) = &name_conflict {
                    tracing::warn!(target: "runtime", peer_id = %fingerprint, name = %peer.name,
                        announced_machine_id = %conflict.announced,
                        paired_machine_id = %conflict.bound,
                        "a peer announced another machine id than the one it was paired as; its name is withheld until it is re-paired");
                    shared.health.observe_machine_id_conflict(
                        &fingerprint,
                        &peer.name,
                        &conflict.bound,
                        &conflict.announced,
                    );
                }
                for (kind, outcome) in keys.iter().filter(|(_, outcome)| outcome.warns()) {
                    let detail = format!("{outcome:?}");
                    tracing::warn!(target: "runtime", peer_id = %fingerprint, name = %peer.name,
                        key_kind = %kind, %detail,
                        "a peer announced a key contradicting the stored one");
                    shared.health.observe_key_record_warning(
                        &fingerprint,
                        &peer.name,
                        kind,
                        detail,
                    );
                }
                if name_conflict.is_none() && keys.values().all(|outcome| !outcome.warns()) {
                    shared.health.clear_record_fact_alerts(&fingerprint);
                }
            }
            Ok(SessionFactsOutcome::Skipped(reason)) => {
                tracing::debug!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                    name = %peer.name, detail = ?reason,
                    "the facts announced by a peer were not recorded");
            }
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                    name = %peer.name, %error,
                    "recording the facts announced by a peer failed");
            }
        }
    }

    /// Keep the version that a phone or an app named, for display. Nothing
    /// depends on it, so a failure is only logged and the session goes on.
    async fn record_app_version(
        &self,
        captured_ceremony_counter: Option<i64>,
        negotiated: &NegotiatedSession,
    ) {
        let (Some(captured), Some(app_version)) = (
            captured_ceremony_counter,
            negotiated.peer_app_version.clone(),
        ) else {
            return;
        };
        let store = Arc::clone(&self.shared.store);
        let peer = self.peer().public_key;
        let recorded = run_blocking("app version of a peer", move || {
            store.record_app_version(peer, captured, &app_version, unix_now_ms())
        })
        .await;
        let error = match recorded {
            Ok(Ok(_)) => return,
            Ok(Err(error)) => error.to_string(),
            Err(failed) => failed.to_string(),
        };
        tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(),
            name = %self.peer().name, %error,
            "could not store the app version that a peer named");
    }

    pub(super) async fn prepare_session(&self, mut raw: RawConnection) -> Option<PreparedSession> {
        let started = tokio::time::Instant::now();
        let peer = self.peer();
        let limits = self.shared.link_limits();
        if !self.admission.new_session_allowed() {
            return None;
        }
        let ours = HelloParams {
            max_subscriptions: limits
                .map_or(peer.max_subscriptions, |limits| limits.max_subscriptions),
            max_body_bytes: limits.map_or(peer.max_body_bytes, |limits| limits.max_body_bytes),
            max_in_flight: limits.map_or(peer.max_in_flight, |limits| limits.max_in_flight),
            keepalive_interval_ms: limits.map_or(
                peer.keepalive_interval_ms,
                crate::settings::LinkLimits::keepalive_interval_ms,
            ),
            incarnation: self.shared.store.effect_incarnation().to_string(),
            ledger_epoch: self.shared.store.ledger_epoch().to_string(),
            device_name: hostname(),
            features: SUPPORTED_FEATURES
                .iter()
                .map(|feature| (*feature).to_string())
                .chain(identity_features(
                    self.shared.dispatch.federated_scopes.get().is_some(),
                    self.shared.catalog.supports_call_origin()
                        && self
                            .admission
                            .roster_entry()
                            .and_then(|entry| entry.device_class)
                            == Some(DeviceClass::Computer),
                ))
                // A phone proves its release build after hello. These features
                // describe what a presence watch supports, not permission to
                // open one.
                .chain(
                    (crate::presence::REVIEWS_ADVERTISED
                        && crate::consent_key::approval_class_admits(
                            self.admission
                                .roster_entry()
                                .and_then(|entry| entry.device_class),
                            crate::presence::WATCH,
                        ))
                    .then_some([
                        fed_core::session::FEATURE_PRESENCE_REVIEW_V1,
                        fed_core::session::FEATURE_PRESENCE_MARKS_V1,
                    ])
                    .into_iter()
                    .flatten()
                    .map(str::to_owned),
                )
                .chain(
                    (crate::presence::PRESENCE_WORDS_SERVED
                        && crate::consent_key::approval_class_admits(
                            self.admission
                                .roster_entry()
                                .and_then(|entry| entry.device_class),
                            crate::presence::WATCH,
                        ))
                    .then_some(fed_core::session::FEATURE_PRESENCE_WORDS_V1)
                    .map(str::to_owned),
                )
                .chain(
                    (crate::presence::PRESENCE_RESULTS_SERVED
                        && crate::consent_key::approval_class_admits(
                            self.admission
                                .roster_entry()
                                .and_then(|entry| entry.device_class),
                            crate::presence::WATCH,
                        ))
                    .then_some(fed_core::session::FEATURE_PRESENCE_RESULT_V1)
                    .map(str::to_owned),
                )
                .chain(
                    self.shared
                        .store
                        .share_ready()
                        .then_some(fed_core::session::FEATURE_SHARE_V1)
                        .into_iter()
                        .map(str::to_string),
                )
                .chain(
                    (self.shared.store.share_ready()
                        && matches!(&*self.shared.catalog_tx.borrow(), Some(Ok(_))))
                    .then_some(fed_core::session::FEATURE_SHARE_V2)
                    .into_iter()
                    .map(str::to_string),
                )
                // Only computers carry leaf links, so only a computer peer is
                // offered leaf bridges.
                .chain(
                    (self
                        .admission
                        .roster_entry()
                        .and_then(|entry| entry.device_class)
                        == Some(DeviceClass::Computer))
                    .then_some(fed_core::session::FEATURE_LEAF_BRIDGE_V1)
                    .into_iter()
                    .map(str::to_string),
                )
                .chain(
                    (self
                        .shared
                        .remote_pairing
                        .get()
                        .is_some_and(|hub| hub.ready())
                        && self
                            .admission
                            .roster_entry()
                            .and_then(|entry| entry.device_class)
                            == Some(DeviceClass::Computer))
                    .then(|| fed_core::remote_pair::FEATURE.to_owned()),
                )
                .chain(
                    (self
                        .shared
                        .remote_pairing
                        .get()
                        .is_some_and(|hub| hub.ready())
                        && self.admission.effective_verified()
                        && self
                            .admission
                            .roster_entry()
                            .and_then(|entry| entry.device_class)
                            == Some(DeviceClass::Computer))
                    .then_some([
                        fed_core::approval_key::FEATURE,
                        fed_core::approval_key::RSA_FEATURE,
                        fed_core::approval_key::OWN_APP_FEATURE,
                        fed_core::introduce::FEATURE,
                        fed_core::introduce::ADDED_FEATURE,
                    ])
                    .into_iter()
                    .flatten()
                    .map(str::to_owned),
                )
                .collect(),
            connection_attempt_id: raw.local_attempt_id.clone(),
            quantum_safe_link: limits.is_none_or(|limits| limits.quantum_safe_link),
            app_version: None,
        };
        // Captured BEFORE the peer's hello is read, so every fact this session
        // writes was announced after the capture. A pairing ceremony between
        // here and the write moves the counter, and the write is skipped.
        let store = Arc::clone(&self.shared.store);
        let peer_key = peer.public_key;
        let ceremony_counter = run_blocking("ceremony counter read", move || {
            store.roster_ceremony_counter(peer_key)
        });
        // Read before the record itself: a change that lands after this read
        // then shows as a newer generation when the session is installed, and
        // the session is rotated instead of keeping a stale record.
        let mut own_record_hello = self.shared.health.own_record_sessions().hello_stamp();
        // An accepting side's hello goes first, and the peer waits for it. Our
        // hello doesn't need the counter, so it isn't read ahead of the rest.
        let (ceremony_counter, announce) =
            tokio::join!(ceremony_counter, self.local_announcement());
        let announce = announce.ok()?.ok()?;
        let captured_ceremony_counter = match ceremony_counter.ok()? {
            Ok(counter) => counter,
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                    name = %peer.name, %error,
                    "could not capture the ceremony counter of a peer; this session records no facts");
                None
            }
        };

        use cortexkit_fed_client::dial::{
            exchange_admitted_hello_checked, AdmittedHelloError, HelloAdmissionStage,
        };
        let mut negotiated = match exchange_admitted_hello_checked(
            &mut raw.stream,
            &mut raw.noise,
            &ours,
            Some(&announce.announcement),
            |stage| async move {
                // Check after hello below, where a connection that was let in
                // can be told of a removal instead of ending in silence.
                if stage == HelloAdmissionStage::AfterHello {
                    return true;
                }
                let admitted = ConnectionManager::dial_admitted_async(
                    &self.shared.store,
                    peer.public_key,
                    &self.admission,
                )
                .await;
                #[cfg(test)]
                if admitted {
                    self.wait_before_hello().await;
                }
                admitted
            },
            self.check_hello_before_send(&announce, raw.hub_attempt),
        )
        .await
        {
            Ok(negotiated) => negotiated,
            Err(AdmittedHelloError::Hello(HelloError::StaleAnnouncement)) => return None,
            Err(AdmittedHelloError::NotAdmitted) => return None,
            Err(AdmittedHelloError::Hello(error)) => {
                if matches!(&error, fed_core::session::HelloError::PeerBye { code }
                    if code == RECIPIENT_TOMBSTONED_BYE)
                    && self.admission.is_computer()
                {
                    self.shared.health.set_session_ended_for_peer(
                        peer.public_key,
                        &peer.name,
                        &CloseReason::PeerBye {
                            code: RECIPIENT_TOMBSTONED_BYE.into(),
                        },
                    );
                } else if self.shared.health.unpaired_there(peer.public_key) {
                    tracing::debug!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                        name = %peer.name, %error, "hello with a peer failed");
                } else if matches!(error, fed_core::session::HelloError::Transport(_))
                    && self.admission.has_other_connection_for_hello_log()
                {
                    tracing::info!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                        name = %peer.name,
                        "crossing connection with a peer closed during hello; another connection is in use");
                } else {
                    tracing::warn!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                        name = %peer.name, %error,
                        "hello with a peer failed");
                }
                return None;
            }
        };

        // Share sessions and leaf bridges have their own admission after hello.
        if negotiated.peer_session_kind == fed_core::share::SessionKind::Ordinary {
            let admitted = ConnectionManager::dial_admitted_async(
                &self.shared.store,
                peer.public_key,
                &self.admission,
            )
            .await;
            if let Some(code) = self.admission.pairing_removal_bye() {
                log_undelivered_bye(
                    &peer.name,
                    send_bye_bounded(&mut raw.stream, &mut raw.noise, code, code).await,
                );
                return None;
            }
            if !admitted {
                return None;
            }
        }

        if let Err((code, message)) = self.introduced_machine_admitted(&negotiated).await {
            log_undelivered_bye(
                &peer.name,
                send_bye_bounded(&mut raw.stream, &mut raw.noise, code, message).await,
            );
            return None;
        }

        if negotiated.peer_session_kind == fed_core::share::SessionKind::Share {
            share_serving::prepare(self, raw, negotiated, ours).await;
            return None;
        }
        // A leaf bridge is never arbitrated against the ordinary session and
        // never becomes one (fed-wire §3.9).
        if negotiated.peer_session_kind == fed_core::share::SessionKind::LeafBridge {
            leaf_bridge::prepare(self, raw, negotiated, &ours).await;
            return None;
        }

        let class = self
            .admission
            .roster_entry()
            .and_then(|entry| entry.device_class);
        if !class.is_some_and(DeviceClass::names_app_version) {
            negotiated.peer_app_version = None;
        }
        if !self.admission.roster_entry().is_some_and(|entry| {
            entry.device_class == Some(DeviceClass::Computer)
                && entry.provenance == Provenance::Local(LocalTrust::Verified)
                && !entry.resync_required
                && !entry.gone_from_account
        }) {
            negotiated.peer_announcement.lets_you_add = None;
        }
        let settled_hello_log = SettledHelloLog::new(&self.admission);
        log_settled_hello(
            peer,
            &negotiated,
            &ours,
            &raw.remote_endpoint,
            started.elapsed().as_millis() as u64,
        );
        if matches!(
            self.admission.roster_entry().map(|entry| entry.provenance),
            Some(Provenance::OrgGrant(OrgMembership::Member))
        ) {
            if let Err(error) = self.shared.catalog.ensure_admission_facts_relay().await {
                tracing::warn!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                    name = %peer.name, %error,
                    "org-member admission-facts capability probe failed");
                if matches!(
                    error,
                    crate::subc::CatalogClientError::IncompatibleDaemon(_)
                        | crate::subc::CatalogClientError::MissingCapability(_)
                ) {
                    log_undelivered_bye(
                        &peer.name,
                        send_bye_bounded(
                            &mut raw.stream,
                            &mut raw.noise,
                            INCOMPATIBLE_DAEMON_BYE,
                            "admission-facts relay capability is required",
                        )
                        .await,
                    );
                }
                return None;
            }
        }
        let peer_fp = peer.public_key.fingerprint();
        match cortexkit_fed_client::check_feature_stability(
            Arc::clone(&self.shared.store),
            peer_fp,
            negotiated.peer_supports_effects(),
        )
        .await
        {
            Err(cortexkit_fed_client::CoordinatorError::FeatureDowngrade) => {
                tracing::warn!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                    name = %peer.name,
                    "a peer omitted effects-v1 while unsettled mutating effects exist");
                log_undelivered_bye(
                    &peer.name,
                    send_bye_bounded(
                        &mut raw.stream,
                        &mut raw.noise,
                        "fed_feature_downgrade",
                        "effects-v1 is required while mutating effects are unsettled",
                    )
                    .await,
                );
                return None;
            }
            Ok(()) => {}
            Err(e) => {
                tracing::error!(target: "runtime", error = %e,
                    "send-log feature-stability check failed");
                return None;
            }
        }
        self.record_peer_announcement(
            captured_ceremony_counter,
            raw.hub_attempt,
            &negotiated.peer_announcement,
        )
        .await
        .ok()?;
        self.record_app_version(captured_ceremony_counter, &negotiated)
            .await;

        let local_is_initiator = raw.noise.is_initiator();
        let candidate = SessionCandidate {
            connection_attempt_id_hex: if local_is_initiator {
                raw.local_attempt_id.clone()
            } else {
                negotiated.peer_connection_attempt_id.clone()
            },
            initiator_pubkey: if local_is_initiator {
                self.shared.keypair.public()
            } else {
                peer.public_key
            },
        };

        own_record_hello.announced = announce.announcement.key_record;
        own_record_hello.seen = negotiated.peer_announcement.key_record_seen.clone();
        own_record_hello.omitted_hub = announce.omitted_hub;
        own_record_hello.pairing_permission = announce.announcement.lets_you_add;
        own_record_hello.pairing_generation =
            raw.hub_attempt.pairing.and_then(|n| n.try_into().ok());
        Some(PreparedSession {
            limits,
            stream: raw.stream,
            noise: raw.noise,
            negotiated,
            ours,
            candidate,
            source: raw.source,
            carrier: raw.carrier,
            own_record_hello,
            remote_pairing_generation: captured_ceremony_counter
                .and_then(|counter| counter.try_into().ok()),
            hub_pairing: raw.hub_attempt.pairing,
            settled_hello_log: Some(settled_hello_log),
        })
    }
}

/// The display name this daemon announces in its hello. Read from the OS, not
/// from `$HOSTNAME`: that variable is a shell convenience that launchd and
/// systemd never set for a supervised process, so an env read announced
/// "unknown-device" on every session from a daemon whose host had a name.
/// The value is display-only on the wire (fed-wire 5.1), which is exactly why
/// the wrong value produced no failure anywhere to notice it by.
pub(super) fn hostname() -> String {
    hostname::get()
        .ok()
        .map(|h| h.to_string_lossy().into_owned())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown-device".to_string())
}
fn identity_features(on_behalf: bool, call_origin: bool) -> impl Iterator<Item = String> {
    [
        on_behalf.then_some(fed_core::session::FEATURE_ON_BEHALF_V1),
        (on_behalf && call_origin).then_some(fed_core::session::FEATURE_CALL_ORIGIN_V1),
    ]
    .into_iter()
    .flatten()
    .map(str::to_string)
}

#[cfg(test)]
#[test]
fn hello_offers_claims_and_call_origin_only_when_both_ends_can_use_them() {
    for on_behalf in [false, true] {
        for daemon in [false, true] {
            let features: Vec<_> = SUPPORTED_FEATURES
                .iter()
                .map(|feature| (*feature).to_string())
                .chain(identity_features(on_behalf, daemon))
                .collect();
            assert_eq!(
                features
                    .iter()
                    .any(|s| s == fed_core::session::FEATURE_ON_BEHALF_V1),
                on_behalf
            );
            assert_eq!(
                features
                    .iter()
                    .any(|s| s == fed_core::session::FEATURE_CALL_ORIGIN_V1),
                on_behalf && daemon
            );
        }
    }
}
