use std::collections::{HashMap, VecDeque};

use rand::{rngs::StdRng, Rng, SeedableRng};
use serde_json::{json, Value};

use super::*;

#[test]
fn settled_ring_matches_fifo_and_claim_model() {
    let claims = [
        None,
        Some(json!({"kind": "agent", "agent_id": "sage", "agent_name": "Sage"})),
        Some(json!({"kind": "agent", "agent_id": "sage", "agent_name": "Archivist"})),
        Some(json!({"kind": "agent", "agent_id": "other"})),
        Some(json!([{"kind": "agent", "agent_id": "sage"}, {"principal": "direct"}])),
        Some(json!({"invalid": [0.0], "agent_name": "Ignored"})),
        Some(json!({"invalid": [-0.0]})),
        Some(json!({"invalid": [0]})),
        Some(Value::Null),
    ];
    let compact = claims
        .each_ref()
        .map(|value| crate::claims::compact_identity(value.as_ref()));
    let identity = claims.each_ref().map(crate::claims::identity);
    let mut random = StdRng::seed_from_u64(44391);
    let mut ring = SettledRing::default();
    let mut members = HashMap::new();
    let mut order = VecDeque::new();
    for step in 0..(5 * SETTLED_RING) {
        let seq = if step < SETTLED_RING {
            step
        } else {
            random.random_range(0..(2 * SETTLED_RING))
        };
        let effect = EffectRef {
            incarnation: format!("incarnation-{}", seq % 3),
            seq: u64::MAX - seq as u64,
        };
        let selected = random.random_range(0..claims.len());
        if step < SETTLED_RING || random.random_bool(0.75) {
            ring.insert(&effect, compact[selected].as_deref()).unwrap();
            if !members.contains_key(&effect) {
                if order.len() == SETTLED_RING {
                    members.remove(&order.pop_front().unwrap());
                }
                order.push_back(effect.clone());
                members.insert(effect.clone(), &identity[selected]);
            }
        }
        let actual = ring.claim(&effect).unwrap();
        let expected = members.get(&effect).copied();
        assert_eq!(actual.is_some(), expected.is_some());
        if let Some((actual, expected)) = actual.zip(expected) {
            for (text, value) in compact.iter().zip(&identity) {
                assert_eq!(actual == text.as_deref(), expected == value);
            }
        }
        if step % 128 == 0 {
            assert!(ring
                .entries()
                .map(|(incarnation, seq, _)| (incarnation, seq))
                .eq(order
                    .iter()
                    .map(|effect| (effect.incarnation.as_str(), effect.seq))));
        }
    }
}

#[test]
fn settled_ring_reuses_all_intern_slots_after_full_turnover() {
    assert!(std::mem::size_of::<Row>() <= 16);
    let mut ring = SettledRing::default();
    for n in 0..(2 * SETTLED_RING) {
        let effect = EffectRef {
            incarnation: format!("incarnation-{n}"),
            seq: 0,
        };
        ring.insert(&effect, Some(&format!("claim-{n}"))).unwrap();
    }
    for (pool, prefix) in [(&ring.incarnations, "incarnation"), (&ring.claims, "claim")] {
        assert_eq!(pool.slots.len(), SETTLED_RING);
        assert_eq!(pool.ids.len(), SETTLED_RING);
        for n in 0..SETTLED_RING {
            assert!(!pool.ids.contains_key(format!("{prefix}-{n}").as_str()));
            assert!(pool
                .ids
                .contains_key(format!("{prefix}-{}", n + SETTLED_RING).as_str()));
        }
    }
}

#[test]
fn settled_ring_cannot_report_absence_after_index_disagrees_with_rows() {
    let mut ring = SettledRing::default();
    let effect = EffectRef {
        incarnation: "incarnation".into(),
        seq: 0,
    };
    ring.insert(&effect, None).unwrap();
    assert_eq!(ring.claim(&effect).unwrap(), Some(None));

    ring.members.clear();
    assert!(ring.claim(&effect).is_err());
    assert!(ring.insert(&effect, None).is_err());
    assert!(ring.contains(&effect).is_err());
}
