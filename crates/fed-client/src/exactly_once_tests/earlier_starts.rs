//! What a new session tells the computer about changes of earlier starts of the
//! app, whose store has a new incarnation at each start.

use fed_core::frame::{ConfirmedRange, MAX_CONFIRMED_RANGES};

use super::*;

/// More than one frame carries, the newest incarnation first.
fn earlier_starts() -> Vec<EffectRef> {
    (0..70)
        .map(|start| EffectRef {
            incarnation: format!("00000000-0000-4000-8000-{start:012x}"),
            seq: 1_000 - start,
        })
        .collect()
}

async fn next_event(peer: &mut LeafPeer) -> SessionEvent {
    timeout(GUARD, peer.events.recv()).await.unwrap().unwrap()
}

/// An app may be open for a few seconds only, so the computer must hear of all
/// of them with the first keepalive, and not on one of the regular ones that
/// follow each other every 15 seconds. It must hear of them only after the
/// library has checked that the computer still has its record.
#[tokio::test(start_paused = true)]
async fn a_session_confirms_the_changes_of_earlier_starts_at_once() {
    for v2 in [true, false] {
        let client = Arc::new(Client::new(MemoryStore::new()));
        let (local, remote) = leaf_transport().await;
        let computer = PeerEpoch {
            fingerprint: local.1.peer_static().fingerprint(),
            incarnation: PEER_INCARNATION.into(),
            ledger_epoch: EPOCH.into(),
        };
        let earlier = earlier_starts();
        let saved = earlier.clone();
        let unsettled = client
            .store_call(move |store| {
                store.state.lock().unwrap().earlier = saved;
                let effect = EffectRef {
                    incarnation: ORIGIN_INCARNATION.into(),
                    seq: store.next_sequence()?,
                };
                store.record_intent(&computer, &effect, "remote", "write")?;
                Ok(effect)
            })
            .await
            .unwrap();
        let mut params = serving_hello();
        if v2 {
            params.features.push(FEATURE_EFFECTS_V2.to_owned());
        }
        let (opened, mut peer) = LeafPeer::connect_transport(&client, local, remote, params).await;
        peer.empty_catalog().await;
        assert_eq!(
            peer.next_frame().await.header,
            FedHeader::EffectStatus {
                effect: unsettled.clone()
            }
        );
        let answer = effect_status_result_header(
            &unsettled.incarnation,
            unsettled.seq,
            EPOCH,
            EffectStatusKind::NotFound,
            None,
            false,
            true,
        );
        peer.handle
            .send(OutboundFrame {
                header_json: answer,
                body: Vec::new(),
            })
            .await
            .unwrap();
        let answered = tokio::time::Instant::now();

        // It also says what this start has settled. Older computers understand
        // only that part.
        let SessionEvent::Keepalive {
            confirmed_watermark: Some(present),
            confirmed_effects,
        } = next_event(&mut peer).await
        else {
            panic!("the first frame after recovery confirms what is settled");
        };
        assert!(answered.elapsed() < Duration::from_secs(1));
        assert_eq!(present, unsettled);
        let expected: Vec<_> = earlier[..MAX_CONFIRMED_RANGES]
            .iter()
            .map(|settled| ConfirmedRange {
                incarnation: settled.incarnation.clone(),
                from: 0,
                to: settled.seq,
            })
            .collect();
        assert_eq!(confirmed_effects, v2.then_some(expected));
        timeout(GUARD, opened).await.unwrap().unwrap().unwrap();

        // Every second regular keepalive carries one of them as a watermark, the
        // others what this start has settled.
        let mut watermarks = Vec::new();
        while watermarks.len() < 4 {
            if let SessionEvent::Keepalive {
                confirmed_watermark,
                confirmed_effects: None,
            } = next_event(&mut peer).await
            {
                watermarks.extend(confirmed_watermark);
            }
        }
        let own = watermarks.iter().filter(|settled| **settled == unsettled);
        assert_eq!(own.count(), 2, "{watermarks:?}");
        watermarks.retain(|settled| *settled != unsettled);
        assert_eq!(watermarks, earlier[..2]);
        client.shutdown().await;
    }
}

/// The computer's record contradicts what this device knows, so nothing there
/// may be deleted on the word of this device.
#[tokio::test]
async fn a_poisoned_epoch_gets_no_confirmation_of_earlier_starts() {
    let client = Arc::new(Client::new(MemoryStore::new()));
    let (before, after) = client
        .store_call(|store| {
            store.state.lock().unwrap().earlier = earlier_starts();
            let before = crate::store::read_earlier_watermarks(store, PEER, EPOCH)?;
            store.poison_epoch(PEER, EPOCH, "test")?;
            let after = crate::store::read_earlier_watermarks(store, PEER, EPOCH)?;
            Ok((before, after))
        })
        .await
        .unwrap();
    assert_eq!(before, earlier_starts()[..MAX_CONFIRMED_RANGES]);
    assert_eq!(after, []);
}
