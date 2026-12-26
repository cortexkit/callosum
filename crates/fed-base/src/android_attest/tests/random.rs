//! Damaged input: nothing may panic, and nothing that means something else may
//! be accepted. The seed is fixed, so a failure repeats.

use std::ops::Range;

use rand::{rngs::StdRng, Rng, SeedableRng};

use super::{
    super::{
        chain::Chain, check_key_description, google_roots, ExpectedApp, KeyProfile, StatusList,
    },
    fixture::*,
    recorded,
};

const SEED: u64 = 0x616c_666f;

/// Cuts the bytes, or changes one to three of them.
fn damage(random: &mut StdRng, bytes: &mut Vec<u8>) {
    if random.random_ratio(1, 4) {
        bytes.truncate(random.random_range(0..bytes.len()));
        return;
    }
    for _ in 0..random.random_range(1..=3) {
        let index = random.random_range(0..bytes.len());
        bytes[index] = match random.random_range(0..3) {
            0 => bytes[index] ^ 1 << random.random_range(0..8),
            1 => random.random(),
            _ => *[0, 0x7f, 0x80, 0xff]
                .get(random.random_range(0..4))
                .unwrap(),
        };
    }
}

#[test]
fn damaged_chains_are_refused() {
    let mut random = StdRng::seed_from_u64(SEED);
    let mut each_damaged = |chain: &[Vec<u8>], accepts: &dyn Fn(&[Vec<u8>]) -> bool| {
        assert!(accepts(chain));
        for _ in 0..1500 {
            let mut damaged = chain.to_vec();
            let index = random.random_range(0..damaged.len());
            damage(&mut random, &mut damaged[index]);
            if damaged != chain {
                assert!(!accepts(&damaged), "{damaged:02x?}");
            }
        }
    };
    for case in [Case::factory(), Case::provisioned(), Case::approval()] {
        each_damaged(&case.encode(), &|chain| case.verify_chain(chain).is_ok());
    }
    // Real chains bring RSA and P-384 signatures. Their keys aren't ours, so
    // only the chain is checked.
    let roots = google_roots().unwrap();
    for name in ["blueline/sdk28/SB_RSA_NONE", "frankel/sdk37/TEE_EC_2026"] {
        each_damaged(&recorded::chain(name), &|chain| {
            Chain::check(chain, &roots).is_ok()
        });
    }
}

fn position(bytes: &[u8], part: &[u8]) -> Range<usize> {
    let mut found = bytes
        .windows(part.len())
        .enumerate()
        .filter(|(_, window)| *window == part)
        .map(|(start, _)| start);
    let start = found.next().unwrap();
    assert!(found.next().is_none(), "the part must be unique");
    start..start + part.len()
}

/// The hardware signs the key description, so nobody can damage it unnoticed.
/// Here it's checked without a signature, to see that only bytes which decide
/// nothing can change without a refusal.
#[test]
fn damaged_key_descriptions_are_refused_or_mean_the_same() {
    let mut random = StdRng::seed_from_u64(SEED);
    let app = ExpectedApp {
        package: PACKAGE,
        signing_digests: &[DIGEST],
    };
    let mut approval = release_key();
    into_approval_key(&mut approval);
    for (key, profile) in [
        (release_key(), KeyProfile::ReleaseProof),
        (approval, KeyProfile::Approval),
    ] {
        let good = key.encode();
        let check = |bytes: &[u8]| check_key_description(bytes, &CHALLENGE, app, profile);
        check(&good).unwrap();

        let entry = |list: &Entries, number: u32| {
            let (_, value) = list.iter().find(|(entry, _)| *entry == number).unwrap();
            position(&good, &tagged(number, value))
        };
        let locked = position(&good, &root_of_trust(0xff, 0));
        let version = position(&good, &package(PACKAGE)).end - 1;
        // The two versions stand before and after the first level.
        assert_eq!(good[..2], [0x30, 0x82]);
        let mut free: Vec<Range<usize>> = vec![
            6..8,
            13..15,
            position(&good, &BOOT_KEY),
            position(&good, &BOOT_HASH),
            // Any value but zero is true.
            locked.start + 2 + 34 + 2..locked.start + 2 + 34 + 3,
            // The app's version.
            version..version + 1,
            entry(&key.software, 701),
        ];
        // What nothing here reads. In the approval key, the kinds of check may
        // change among the allowed ones.
        for number in [3, 705, 706, 718] {
            free.push(entry(&key.hardware, number));
        }
        if profile == KeyProfile::Approval {
            free.push(entry(&key.hardware, 504));
        }

        let mut accepted = 0;
        for _ in 0..60_000 {
            let mut damaged = good.clone();
            damage(&mut random, &mut damaged);
            let same_length = damaged.len() == good.len();
            if damaged == good || check(&damaged).is_err() {
                continue;
            }
            assert!(same_length, "a cut description was accepted");
            for (index, (before, after)) in good.iter().zip(&damaged).enumerate() {
                assert!(
                    before == after || free.iter().any(|range| range.contains(&index)),
                    "byte {index} changed from {before:02x} to {after:02x}: {damaged:02x?}"
                );
            }
            accepted += 1;
        }
        // Otherwise the check above has seen nothing.
        assert!(accepted > 100, "{accepted}");
    }
}

#[test]
fn damaged_status_lists_do_not_panic() {
    let mut random = StdRng::seed_from_u64(SEED);
    let good = br#"{"entries":{"cc1a391fa2d5":{"status":"REVOKED","reason":"KEY_COMPROMISE"},"6681152659205225093":{"status":"SUSPENDED"}}}"#;
    StatusList::parse(good).unwrap();
    for length in 0..good.len() {
        assert!(StatusList::parse(&good[..length]).is_err());
    }
    for _ in 0..60_000 {
        let mut damaged = good.to_vec();
        damage(&mut random, &mut damaged);
        // A list isn't signed, so another digit is another valid list. A list
        // that is accepted still has both entries, or one of two equal ones.
        if let Ok(list) = StatusList::parse(&damaged) {
            assert_ne!(list, StatusList::default());
        }
    }
}
