pub(crate) mod fixture;
mod random;
mod recorded;

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use super::{
    expected_app, google_roots, verify_session_signature,
    AndroidAttestError::{self as Error, *},
    KeyProfile, Provisioning, Refusal, SecurityLevel, StatusList, StatusListError, TrustedRoot,
};
use fixture::*;

/// What `change` turns an accepted case into. The unchanged case is checked
/// first, so that a refusal can only come from the change.
#[track_caller]
fn changed(mut case: Case, change: impl FnOnce(&mut Case)) -> Result<super::VerifiedKey, Error> {
    case.verify().expect("the unchanged case is accepted");
    change(&mut case);
    case.verify()
}

#[track_caller]
fn refused(case: Case, change: impl FnOnce(&mut Case), error: Error) {
    assert_eq!(changed(case, change).map(|_| ()), Err(error));
}

/// Like `refused` for a change of the key description, on both kinds of chain.
#[track_caller]
fn key_refused(change: impl Fn(&mut KeySpec), error: Error) {
    for case in [Case::factory(), Case::provisioned()] {
        refused(case, |case| change(case.key()), error);
    }
}

#[track_caller]
fn approval_refused(change: impl Fn(&mut KeySpec), error: Error) {
    refused(Case::approval(), |case| change(case.key()), error);
}

fn listed(serials: &[&str]) -> StatusList {
    let entries: serde_json::Map<_, _> = serials
        .iter()
        .map(|serial| (serial.to_string(), serde_json::json!({"status": "REVOKED"})))
        .collect();
    StatusList::parse(
        serde_json::json!({ "entries": entries })
            .to_string()
            .as_bytes(),
    )
    .unwrap()
}

// --- What an accepted chain yields ---

#[test]
fn accepted_chains_report_the_key_and_its_origin() {
    let factory = Case::factory().verify().unwrap();
    assert_eq!(factory.public_key, leaf_public_key());
    assert_eq!(factory.serials, ["1", "5401", "388", "ca11"]);
    assert_eq!(factory.security_level, SecurityLevel::TrustedEnvironment);
    assert_eq!(factory.provisioning, Provisioning::Factory);
    assert_eq!(factory.os_version, Some(160_000));
    assert_eq!(factory.os_patch_level, Some(202_912));
    assert!(!factory.written_loosely);

    let provisioned = Case::provisioned().verify().unwrap();
    assert_eq!(provisioned.public_key, leaf_public_key());
    assert_eq!(provisioned.serials, ["1", "f165", "6e8e", "38826", "ca11"]);
    assert_eq!(provisioned.provisioning, Provisioning::Google);

    let strong_box = changed(Case::approval(), |case| {
        case.key().attestation_level = STRONG_BOX;
        case.key().keymint_level = STRONG_BOX;
    });
    assert_eq!(strong_box.unwrap().security_level, SecurityLevel::StrongBox);
}

// --- The chain ---

#[test]
fn chains_of_the_wrong_size_are_refused() {
    let case = Case::factory();
    let chain = case.encode();
    for count in 0..3 {
        assert_eq!(case.verify_chain(&chain[..count]), Err(ChainSize));
    }
    let mut eleven = chain.clone();
    eleven.resize(11, chain[3].clone());
    assert_eq!(case.verify_chain(&eleven), Err(ChainSize));
    refused(
        Case::factory(),
        |case| {
            case.chain[0].extra.push(tlv(
                &[0x30],
                &[
                    tlv(&[0x06], &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 9]),
                    octets(&[0; 16 * 1024]),
                ]
                .concat(),
            ));
        },
        ChainSize,
    );
}

#[test]
fn certificates_with_trailing_or_missing_bytes_are_refused() {
    let case = Case::factory();
    for index in 0..4 {
        let mut chain = case.encode();
        chain[index].push(0);
        assert_eq!(case.verify_chain(&chain), Err(CertificateEncoding));
        let mut chain = case.encode();
        chain[index].pop();
        assert_eq!(case.verify_chain(&chain), Err(CertificateEncoding));
    }
}

#[test]
fn chains_in_the_wrong_order_or_with_a_gap_are_refused() {
    refused(Case::factory(), |case| case.chain.reverse(), UntrustedRoot);
    refused(Case::factory(), |case| case.chain.swap(1, 2), IssuerName);
    refused(
        Case::provisioned(),
        |case| case.chain.swap(2, 3),
        IssuerName,
    );
    for index in 1..3 {
        refused(
            Case::factory(),
            |case| {
                case.chain.remove(index);
            },
            IssuerName,
        );
    }
    refused(
        Case::factory(),
        |case| {
            case.chain.pop();
        },
        UntrustedRoot,
    );
}

#[test]
fn a_foreign_root_with_the_right_name_is_refused() {
    refused(
        Case::factory(),
        |case| {
            case.chain[3].key = FOREIGN_KEY;
            case.chain[3].signer = FOREIGN_KEY;
            case.chain[2].signer = FOREIGN_KEY;
        },
        UntrustedRoot,
    );
    // The chain made here doesn't end at Google.
    refused(
        Case::factory(),
        |case| case.roots = google_roots().unwrap(),
        UntrustedRoot,
    );
    refused(Case::factory(), |case| case.roots.clear(), UntrustedRoot);
}

#[test]
fn a_root_certificate_that_the_root_did_not_sign_is_refused() {
    // Anybody can write this: the trusted key and name, but a serial number
    // that isn't on the status list.
    refused(
        Case::factory(),
        |case| {
            case.chain[3].serial = vec![0x77];
            case.chain[3].signer = FOREIGN_KEY;
        },
        CertificateSignature,
    );
    refused(
        Case::factory(),
        |case| case.chain[3].issuer = case.chain[2].subject.clone(),
        IssuerName,
    );
}

#[test]
fn a_root_repeated_in_the_middle_is_refused() {
    for case in [Case::factory(), Case::provisioned()] {
        refused(
            case,
            |case| {
                let root = case.chain.last().unwrap().clone();
                case.chain.push(root);
            },
            RepeatedRoot,
        );
    }
}

#[test]
fn a_link_with_another_name_or_key_is_refused() {
    for index in 0..3 {
        refused(
            Case::factory(),
            |case| case.chain[index].signer = FOREIGN_KEY,
            CertificateSignature,
        );
        refused(
            Case::factory(),
            |case| case.chain[index].issuer = case.chain[0].subject.clone(),
            IssuerName,
        );
    }
}

#[test]
fn other_signature_algorithms_are_refused() {
    let case = Case::factory();
    // ecdsa-with-SHA256 becomes ecdsa-with-SHA512, in both places and in one.
    let sha256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
    let places = |certificate: &[u8]| -> Vec<usize> {
        certificate
            .windows(sha256.len())
            .enumerate()
            .filter(|(_, window)| *window == sha256)
            .map(|(start, _)| start + sha256.len() - 1)
            .collect()
    };
    for index in 0..4 {
        let chain = case.encode();
        let found = places(&chain[index]);
        assert_eq!(found.len(), 2);
        for changed in [&found[..], &found[..1], &found[1..]] {
            let mut chain = chain.clone();
            for place in changed {
                chain[index][*place] = 4;
            }
            assert_eq!(case.verify_chain(&chain), Err(SignatureAlgorithm));
        }
    }
}

#[test]
fn issuers_must_be_allowed_to_issue() {
    for index in 1..5 {
        for change in [
            (|issuer| issuer.may_issue = Some(false)) as fn(&mut CertificateSpec),
            |issuer| issuer.may_issue = None,
            |issuer| issuer.key_usage = Some(0x80),
        ] {
            refused(
                Case::provisioned(),
                |case| change(&mut case.chain[index]),
                IssuerNotAllowed,
            );
        }
    }
    // Two issuers stand between the top one and the key.
    refused(
        Case::provisioned(),
        |case| case.chain[3].path_length = Some(1),
        IssuerNotAllowed,
    );
    changed(Case::provisioned(), |case| {
        case.chain[3].key_usage = None;
    })
    .unwrap();
}

#[test]
fn only_a_factory_key_signer_may_lack_the_right_to_issue() {
    let not_an_issuer = |issuer: &mut CertificateSpec| {
        issuer.may_issue = Some(false);
        issuer.key_usage = Some(0x80);
    };
    // As on the Pixel 2 and the Sony Xperia 10 III.
    changed(Case::factory(), |case| not_an_issuer(&mut case.chain[1])).unwrap();
    for index in 2..4 {
        refused(
            Case::factory(),
            |case| not_an_issuer(&mut case.chain[index]),
            IssuerNotAllowed,
        );
    }
    // The exception opens no way for a second key certificate below the first.
    refused(
        Case::factory(),
        |case| {
            not_an_issuer(&mut case.chain[1]);
            case.extend_after_key();
        },
        ContinuesAfterKey,
    );
}

#[test]
fn certificates_with_extensions_of_unclear_meaning_are_refused() {
    refused(
        Case::factory(),
        |case| case.chain[1].extra.push(unknown_extension(true)),
        CriticalExtension,
    );
    changed(Case::factory(), |case| {
        case.chain[1].extra.push(unknown_extension(false));
    })
    .unwrap();
    // A second key description of the same certificate.
    refused(
        Case::factory(),
        |case| {
            let extension = second_key_description(case.key());
            case.chain[0].extra.push(extension);
        },
        CertificateEncoding,
    );
}

#[test]
fn a_key_that_is_no_point_on_the_curve_is_refused() {
    let point = leaf_public_key();
    let mut off_curve = point.to_vec();
    off_curve[64] ^= 1;
    let mut compressed = point[..33].to_vec();
    compressed[0] = 2 | point[64] & 1;
    let mut hybrid = point.to_vec();
    hybrid[0] = 6 | point[64] & 1;
    for bytes in [off_curve, compressed, hybrid, vec![0], Vec::new()] {
        refused(
            Case::factory(),
            |case| case.chain[0].point = Some(bytes),
            PublicKey,
        );
    }
}

// --- Which certificate counts ---

#[test]
fn a_certificate_signed_by_an_attested_key_is_refused() {
    for case in [Case::factory(), Case::provisioned()] {
        refused(case.clone(), Case::extend_after_key, ContinuesAfterKey);
        // The certificate after the key needn't claim anything itself.
        refused(
            case,
            |case| {
                case.extend_after_key();
                case.chain[0].attested = None;
            },
            ContinuesAfterKey,
        );
    }
    refused(
        Case::factory(),
        |case| case.chain[0].attested = None,
        NoKeyDescription,
    );
}

#[test]
fn the_key_must_directly_follow_the_provisioning_information() {
    for index in [0, 2, 3, 4] {
        refused(
            Case::provisioned(),
            |case| case.chain[index].provisioning = true,
            ProvisioningPosition,
        );
    }
}

// --- Validity periods ---

/// The provisioned chain ends with its key signer, on 10 January 2030.
const PROVISIONED_END: u64 = NOW + 9 * DAY;
/// It begins on 25 December 2029.
const PROVISIONED_START: u64 = NOW - 7 * DAY;
/// 1 January 2040, the end of every certificate above the factory key.
const FACTORY_END: u64 = 2_208_988_800;
/// 1 January 2020.
const FACTORY_START: u64 = 1_577_836_800;

#[test]
fn an_expired_provisioned_chain_is_refused_and_an_expired_factory_chain_accepted() {
    let at = |case: Case, now| changed(case, |case| case.now = now).map(|_| ());
    assert_eq!(at(Case::provisioned(), PROVISIONED_END + DAY), Ok(()));
    assert_eq!(
        at(Case::provisioned(), PROVISIONED_END + DAY + 1),
        Err(Expired)
    );
    assert_eq!(at(Case::factory(), FACTORY_END + 1000 * DAY), Ok(()));

    assert_eq!(at(Case::provisioned(), PROVISIONED_START - DAY), Ok(()));
    assert_eq!(
        at(Case::provisioned(), PROVISIONED_START - DAY - 1),
        Err(NotYetValid)
    );
    assert_eq!(at(Case::factory(), FACTORY_START - DAY), Ok(()));
    assert_eq!(
        at(Case::factory(), FACTORY_START - DAY - 1),
        Err(NotYetValid)
    );
    assert_eq!(at(Case::factory(), 0), Err(NotYetValid));
    assert_eq!(at(Case::provisioned(), u64::MAX), Err(Expired));
}

#[test]
fn every_certificate_of_a_provisioned_chain_must_be_valid() {
    for index in 0..5 {
        refused(
            Case::provisioned(),
            |case| case.chain[index].not_after = "20291230000000Z",
            Expired,
        );
        refused(
            Case::provisioned(),
            |case| case.chain[index].not_before = "20300103000000Z",
            NotYetValid,
        );
    }
}

#[test]
fn a_chain_of_unclear_origin_must_be_valid() {
    // Names and lengths that Google's factory chains don't have.
    let unnamed = |case: &mut Case| {
        let name = case.chain[0].subject.clone();
        case.chain[2].subject = name.clone();
        case.chain[1].issuer = name;
    };
    let accepted = changed(Case::factory(), unnamed).unwrap();
    assert_eq!(accepted.provisioning, Provisioning::Unknown);
    refused(
        Case::factory(),
        |case| {
            unnamed(case);
            case.now = FACTORY_END + 2 * DAY;
        },
        Expired,
    );

    let shorter = |case: &mut Case| {
        case.chain.remove(2);
        case.chain[1].issuer = case.chain[2].subject.clone();
        case.chain[1].signer = case.chain[2].key;
    };
    let accepted = changed(Case::factory(), shorter).unwrap();
    assert_eq!(accepted.provisioning, Provisioning::Unknown);
    refused(
        Case::factory(),
        |case| {
            shorter(case);
            case.now = FACTORY_END + 2 * DAY;
        },
        Expired,
    );

    // A name like the maker's doesn't outweigh Google's provisioning mark.
    let marked = |case: &mut Case| case.chain[1].provisioning = true;
    let accepted = changed(Case::factory(), marked).unwrap();
    assert_eq!(accepted.provisioning, Provisioning::Google);
    refused(
        Case::factory(),
        |case| {
            marked(case);
            case.now = FACTORY_END + 2 * DAY;
        },
        Expired,
    );
}

#[test]
fn an_approval_key_is_accepted_after_its_chain_expired() {
    let accepted = changed(Case::approval(), |case| {
        case.now = PROVISIONED_END + 400 * DAY;
    });
    assert_eq!(accepted.unwrap().provisioning, Provisioning::Google);
}

// --- The status list ---

#[test]
fn a_listed_serial_number_is_refused_at_every_position() {
    for case in [Case::factory(), Case::provisioned(), Case::approval()] {
        let serials = case.verify().unwrap().serials;
        assert_eq!(serials.len(), case.chain.len());
        for serial in &serials {
            refused(
                case.clone(),
                |case| case.status = listed(&["abc", serial]),
                Revoked,
            );
        }
    }
    changed(Case::factory(), |case| {
        // The sign byte and leading zeros aren't part of the list's form, nor
        // is a serial number ever read as decimal: 0x5401 is 21505.
        case.status = listed(&["21505", "540", "15401", "ca110"]);
    })
    .unwrap();
}

#[test]
fn serial_numbers_take_the_form_of_the_list() {
    for (serial, form) in [
        (&[0x05, 0x01, 0x41][..], "50141"),
        (&[0x00, 0x80], "80"),
        (&[0x00, 0xff, 0x00], "ff00"),
        (&[0x7f], "7f"),
        (&[0x10, 0x00], "1000"),
        (&[0x00], "0"),
    ] {
        let mut case = Case::factory();
        case.chain[1].serial = serial.to_vec();
        assert_eq!(case.verify().unwrap().serials[1], form);
        case.status = listed(&[form]);
        assert_eq!(case.verify(), Err(Revoked));
    }
    refused(
        Case::factory(),
        |case| case.chain[1].serial = vec![0x80],
        SerialNumber,
    );
    for not_der in [&[][..], &[0x00, 0x7f]] {
        let mut case = Case::factory();
        case.chain[1].serial = not_der.to_vec();
        assert!(matches!(
            case.verify(),
            Err(SerialNumber | CertificateEncoding)
        ));
    }
}

#[test]
fn the_status_list_is_strict_about_what_it_needs() {
    let parse = |json: &str| StatusList::parse(json.as_bytes());
    let list = parse(
        r#"{"future": [1], "entries": {
            "cc1a391fa2d595cd36f20144f03666c": {"status": "REVOKED", "reason": "KEY_COMPROMISE"},
            "6681152659205225093": {"status": "SUSPENDED", "expires": "2030-01-01"},
            "ab": {"status": "SOMETHING_NEW", "more": {"x": null}},
            "00CD": {"status": "REVOKED"}
        }}"#,
    )
    .unwrap();
    for serial in [
        "cc1a391fa2d595cd36f20144f03666c",
        "6681152659205225093",
        "ab",
        "cd",
    ] {
        assert!(list.contains(serial), "{serial}");
    }
    assert!(!list.contains("5cb8301c9ce51185"));
    parse(r#"{"entries": {}}"#).unwrap();

    for bad in [
        "",
        "[]",
        "{}",
        r#"{"entries": null}"#,
        r#"{"entries": []}"#,
        r#"{"entries": ["ab"]}"#,
        r#"{"entries": {"ab": {}}}"#,
        r#"{"entries": {"ab": "REVOKED"}}"#,
        r#"{"entries": {"ab": {"status": null}}}"#,
        r#"{"entries": {"ab": {"status": 1}}}"#,
        r#"{"entries": {"": {"status": "REVOKED"}}}"#,
        r#"{"entries": {"0xab": {"status": "REVOKED"}}}"#,
        r#"{"entries": {"ab ": {"status": "REVOKED"}}}"#,
        r#"{"entries": {}, "entries": {}}"#,
        r#"{"entries": {}} x"#,
        r#"{"entries": {"ab": {"status": "REVOKED"}}"#,
    ] {
        assert_eq!(parse(bad), Err(StatusListError::Malformed), "{bad}");
    }

    let padded = |length: usize| {
        let list = r#"{"entries": {}}"#;
        format!("{list}{}", " ".repeat(length - list.len()))
    };
    parse(&padded(super::status_list::MAX_STATUS_LIST_BYTES)).unwrap();
    assert_eq!(
        parse(&padded(super::status_list::MAX_STATUS_LIST_BYTES + 1)),
        Err(StatusListError::TooLarge)
    );
}

// --- The key description ---

#[test]
fn a_software_level_in_either_place_is_refused() {
    key_refused(|key| key.attestation_level = SOFTWARE, SoftwareKey);
    key_refused(|key| key.keymint_level = SOFTWARE, SoftwareKey);
    key_refused(
        |key| key.attestation_level = STRONG_BOX,
        MixedSecurityLevels,
    );
    key_refused(|key| key.keymint_level = STRONG_BOX, MixedSecurityLevels);
    key_refused(|key| key.keymint_level = 3, KeyDescriptionEncoding);
}

#[test]
fn another_challenge_is_refused() {
    refused(Case::factory(), |case| case.challenge[31] ^= 1, Challenge);
    key_refused(|key| key.challenge.clear(), Challenge);
    key_refused(|key| key.challenge.push(0), Challenge);
    key_refused(|key| key.challenge.truncate(31), Challenge);
}

#[test]
fn an_unlocked_phone_or_another_system_is_refused() {
    let set_root = |locked, state| {
        move |key: &mut KeySpec| put(&mut key.hardware, 704, root_of_trust(locked, state))
    };
    key_refused(set_root(0, 0), DeviceUnlocked);
    key_refused(set_root(0, 2), DeviceUnlocked);
    // Self-signed, unverified, failed.
    for state in 1..4 {
        key_refused(set_root(0xff, state), BootNotVerified);
    }
    key_refused(set_root(0xff, 4), KeyDescriptionEncoding);
}

#[test]
fn a_key_of_another_kind_or_purpose_is_refused() {
    let hardware = |number, value: Vec<u8>| {
        move |key: &mut KeySpec| put(&mut key.hardware, number, value.clone())
    };
    key_refused(hardware(2, integer(1)), Algorithm);
    key_refused(hardware(2, integer(4)), Algorithm);
    key_refused(hardware(10, integer(2)), Algorithm);
    // Signing and verifying, signing and issuing key certificates, nothing.
    key_refused(hardware(1, set(&[integer(2), integer(3)])), Purpose);
    key_refused(hardware(1, set(&[integer(2), integer(7)])), Purpose);
    key_refused(hardware(1, set(&[integer(7)])), Purpose);
    key_refused(hardware(1, set(&[])), Purpose);
    // No digest, SHA-512 only.
    key_refused(hardware(5, set(&[integer(0)])), Digest);
    key_refused(hardware(5, set(&[integer(6)])), Digest);
    // Derived, imported, imported in wrapped form.
    for origin in [1, 2, 4] {
        key_refused(hardware(702, integer(origin)), Origin);
    }
    changed(Case::factory(), |case| {
        put(
            &mut case.key().hardware,
            5,
            set(&[integer(0), integer(4), integer(6)]),
        );
    })
    .unwrap();
}

#[test]
fn a_statement_only_in_the_software_list_does_not_count() {
    for (number, error) in [
        (1, Purpose),
        (2, Algorithm),
        (5, Digest),
        (10, Algorithm),
        (503, AuthRequired),
        (702, Origin),
        (704, NoRootOfTrust),
    ] {
        key_refused(
            |key| {
                let value = remove(&mut key.hardware, number);
                put(&mut key.software, number, value);
            },
            error,
        );
    }
    approval_refused(
        |key| {
            let value = remove(&mut key.hardware, 504);
            put(&mut key.software, 504, value);
        },
        UserAuthType,
    );
    // The app is known to the system only, so the hardware's list is no place
    // for it.
    key_refused(
        |key| {
            let value = remove(&mut key.software, 709);
            put(&mut key.hardware, 709, value);
        },
        NoApplicationId,
    );
}

#[test]
fn only_exactly_our_app_is_accepted() {
    let app = |packages: &'static [&'static str], digests: &'static [[u8; 32]]| {
        move |key: &mut KeySpec| put(&mut key.software, 709, application(packages, digests))
    };
    key_refused(app(&["io.example.phony"], &[DIGEST]), Package);
    key_refused(app(&["io.example.phone.debug"], &[DIGEST]), Package);
    key_refused(app(&[PACKAGE, "io.example.second"], &[DIGEST]), Package);
    key_refused(app(&["a.first", PACKAGE], &[DIGEST]), Package);
    key_refused(app(&[], &[DIGEST]), Package);
    key_refused(app(&[PACKAGE], &[OTHER_DIGEST]), SigningDigest);
    key_refused(app(&[PACKAGE], &[DIGEST, OTHER_DIGEST]), SigningDigest);
    key_refused(app(&[PACKAGE], &[]), SigningDigest);

    // During a change of the signing key, both certificates are allowed.
    for digests in [&[DIGEST][..], &[OTHER_DIGEST], &[DIGEST, OTHER_DIGEST]] {
        let mut case = Case::factory();
        case.digests = vec![OTHER_DIGEST, DIGEST];
        put(
            &mut case.key().software,
            709,
            application(&[PACKAGE], digests),
        );
        case.verify().unwrap();
    }
}

#[test]
fn an_empty_digest_list_refuses_every_chain() {
    for case in [Case::factory(), Case::provisioned(), Case::approval()] {
        refused(case, |case| case.digests.clear(), SigningDigest);
    }
    let mut case = Case::factory();
    case.digests.clear();
    put(&mut case.key().software, 709, application(&[PACKAGE], &[]));
    assert_eq!(case.verify(), Err(SigningDigest));
}

#[test]
fn the_release_proof_key_signs_without_asking() {
    key_refused(
        |key| {
            remove(&mut key.hardware, 503);
        },
        AuthRequired,
    );
    // The key made for approvals isn't a release proof, and the other way.
    refused(
        Case::approval(),
        |case| case.profile = KeyProfile::ReleaseProof,
        AuthRequired,
    );
    refused(
        Case::provisioned(),
        |case| case.profile = KeyProfile::Approval,
        AuthNotRequired,
    );
}

/// The hardware itself says so: a statement of the system isn't enough. The
/// chain is shown months later, so its validity period doesn't count.
#[test]
fn the_second_key_signs_without_asking() {
    Case::tap().verify().unwrap();
    changed(Case::tap(), |case| case.now += 10 * 365 * 24 * 60 * 60).unwrap();
    refused(
        Case::tap(),
        |case| {
            let nobody = remove(&mut case.key().hardware, 503);
            put(&mut case.key().software, 503, nobody);
        },
        AuthRequired,
    );
    refused(
        Case::approval(),
        |case| case.profile = KeyProfile::Tap,
        AuthRequired,
    );
    assert_eq!(AuthRequired.approval_refusal(), "person_check");
}

#[test]
fn the_approval_key_asks_for_the_person_each_time() {
    for kinds in 1..=3 {
        changed(Case::approval(), |case| {
            put(&mut case.key().hardware, 504, integer(kinds));
        })
        .unwrap();
    }
    for kinds in [0, 4, 7, 1 << 31 | 1, u64::from(u32::MAX), 1 << 32 | 1] {
        approval_refused(
            |key| put(&mut key.hardware, 504, integer(kinds)),
            UserAuthType,
        );
    }
    approval_refused(
        |key| {
            remove(&mut key.hardware, 504);
        },
        UserAuthType,
    );
    // A time window of any length, in either list, even an empty one.
    for seconds in [0, 1, 30] {
        approval_refused(
            |key| put(&mut key.hardware, 505, integer(seconds)),
            AuthTimeout,
        );
        approval_refused(
            |key| put(&mut key.software, 505, integer(seconds)),
            AuthTimeout,
        );
    }
    approval_refused(|key| put(&mut key.hardware, 503, null()), AuthNotRequired);
    approval_refused(|key| put(&mut key.software, 503, null()), AuthNotRequired);
}

#[test]
fn harmless_deviations_from_der_are_accepted_and_reported() {
    for locked in [0x01, 0x80, 0xfe] {
        let accepted = changed(Case::factory(), |case| {
            put(&mut case.key().hardware, 704, root_of_trust(locked, 0));
        });
        assert!(accepted.unwrap().written_loosely);
    }
    for change in [
        (|key| key.hardware.reverse()) as fn(&mut KeySpec),
        |key| key.hardware.swap(0, 1),
        |key| key.software.reverse(),
        |key| {
            put(
                &mut key.hardware,
                5,
                set(&[integer(6), integer(4), integer(0)]),
            );
        },
    ] {
        let accepted = changed(Case::factory(), |case| change(case.key()));
        assert!(accepted.unwrap().written_loosely);
    }
    // Newer Android versions add tags; that's no deviation.
    let accepted = changed(Case::factory(), |case| {
        put(&mut case.key().hardware, 30, integer(1));
        put(&mut case.key().hardware, 900, octets(b"new"));
        put(&mut case.key().software, 1200, null());
    });
    assert!(!accepted.unwrap().written_loosely);
}

#[test]
fn a_key_description_with_two_readings_is_refused() {
    let hardware = |number, value: Vec<u8>| {
        move |key: &mut KeySpec| put(&mut key.hardware, number, value.clone())
    };
    type Change = Box<dyn Fn(&mut KeySpec)>;
    let mut cases: Vec<Change> = vec![
        // The same tag twice, with equal and different values, known and not.
        Box::new(|key| key.hardware.push((704, root_of_trust(0xff, 0)))),
        Box::new(|key| key.hardware.insert(0, (704, root_of_trust(0, 2)))),
        Box::new(|key| key.software.push((709, application(&[PACKAGE], &[DIGEST])))),
        Box::new(|key| key.hardware.extend([(999, null()), (999, null())])),
        // The same member twice.
        Box::new(hardware(1, set(&[integer(2), integer(2)]))),
        Box::new(hardware(5, set(&[integer(4), integer(4)]))),
        Box::new(|key| {
            put(
                &mut key.software,
                709,
                application(&[PACKAGE], &[DIGEST, DIGEST]),
            );
        }),
        Box::new(|key| {
            put(
                &mut key.software,
                709,
                application(&[PACKAGE, PACKAGE], &[DIGEST]),
            );
        }),
        // A BOOLEAN that isn't one byte.
        Box::new(hardware(
            704,
            sequence(&[
                octets(&BOOT_KEY),
                tlv(&[0x01], &[0xff, 0xff]),
                enumerated(0),
                octets(&BOOT_HASH),
            ]),
        )),
        Box::new(hardware(
            704,
            sequence(&[octets(&BOOT_KEY), tlv(&[0x01], &[]), enumerated(0)]),
        )),
        // Bytes after the end, at each level.
        Box::new(|key| key.trailing = null()),
        Box::new(hardware(2, [integer(3), null()].concat())),
        Box::new(hardware(
            704,
            sequence(&[
                octets(&BOOT_KEY),
                boolean(0xff),
                enumerated(0),
                octets(&BOOT_HASH),
                null(),
            ]),
        )),
        Box::new(|key| {
            let app = sequence(&[set(&[package(PACKAGE)]), set(&[octets(&DIGEST)]), null()]);
            put(&mut key.software, 709, octets(&app));
        }),
        Box::new(|key| {
            let app = sequence(&[set(&[package(PACKAGE)]), set(&[octets(&DIGEST)])]);
            put(&mut key.software, 709, octets(&[app, null()].concat()));
        }),
        // A flag with a value, and a value of another type.
        Box::new(hardware(503, tlv(&[0x05], &[0]))),
        Box::new(hardware(503, boolean(0xff))),
        Box::new(hardware(2, enumerated(3))),
        Box::new(hardware(1, integer(2))),
        Box::new(hardware(1, sequence(&[integer(2)]))),
        Box::new(hardware(704, set(&[]))),
    ];
    // Numbers that a careless reader would cut to the right value: 2^64 + 3
    // and 2^8 + 3, a needless zero in front, a negative number, no bytes.
    for content in [
        &[1, 0, 0, 0, 0, 0, 0, 0, 3][..],
        &[0, 3],
        &[0xff, 0x03],
        &[],
    ] {
        cases.push(Box::new(hardware(2, tlv(&[0x02], content))));
    }
    for (index, change) in cases.iter().enumerate() {
        let result = changed(Case::factory(), |case| change(case.key()));
        assert_eq!(
            result.map(|_| ()),
            Err(KeyDescriptionEncoding),
            "case {index}"
        );
    }
    key_refused(hardware(2, integer(256 + 3)), Algorithm);
}

#[test]
fn tags_and_lengths_have_one_encoding() {
    use super::reader::{Malformed, Reader};
    let number = |bytes: &[u8]| Reader::new(bytes).element()?.explicit().map(|(n, _)| n);
    assert_eq!(number(&[0xaa, 2, 5, 0]), Ok(10));
    assert_eq!(number(&[0xbf, 0x85, 0x45, 2, 5, 0]), Ok(709));
    assert_eq!(
        number(&[0xbf, 0x8f, 0xff, 0xff, 0xff, 0x7f, 2, 5, 0]),
        Ok(u32::MAX)
    );
    for bad in [
        // 10 in the long form, a needless zero in front, 2^32 + 709, no end.
        &[0xbf, 0x0a, 2, 5, 0][..],
        &[0xbf, 0x80, 0x85, 0x45, 2, 5, 0],
        &[0xbf, 0x90, 0x80, 0x80, 0x85, 0x45, 2, 5, 0],
        &[0xbf, 0x85],
        // Not explicit, not context-specific.
        &[0x8a, 1, 0],
        &[0x6a, 2, 5, 0],
        // 2 in the long form, an indefinite length, a length past the end.
        &[0xaa, 0x81, 2, 5, 0],
        &[0xaa, 0x80, 5, 0, 0, 0],
        &[0xaa, 3, 5, 0],
        &[0xaa, 0x85, 0, 0, 0, 0, 2, 5, 0],
        &[0xaa, 0x84, 0xff, 0xff, 0xff, 0xff, 5, 0],
        &[0xaa],
        &[],
    ] {
        assert_eq!(number(bad), Err(Malformed), "{bad:02x?}");
    }
}

// --- The session signature ---

#[test]
fn a_session_signature_covers_the_challenge_as_a_message() {
    let key = leaf_public_key();
    let signature = sign(LEAF_SEED, &CHALLENGE);
    verify_session_signature(&key, &CHALLENGE, &signature).unwrap();

    let refused = |key: &[u8; 65], challenge: &[u8; 32], signature: &[u8]| {
        assert_eq!(
            verify_session_signature(key, challenge, signature),
            Err(SessionSignature)
        );
    };
    refused(&key, &[0xc5; 32], &signature);
    refused(&public_key(FOREIGN_KEY), &CHALLENGE, &signature);
    refused(&key, &CHALLENGE, &sign(FOREIGN_KEY, &CHALLENGE));
    refused(&key, &CHALLENGE, &[]);
    refused(&key, &CHALLENGE, &signature[..signature.len() - 1]);
    refused(&key, &CHALLENGE, &[&signature[..], &[0]].concat());
    let mut off_curve = key;
    off_curve[64] ^= 1;
    refused(&off_curve, &CHALLENGE, &signature);
    // Sixty-four raw bytes, and a signature over the challenge as a digest.
    use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
    let parsed = Signature::from_der(&signature).unwrap();
    refused(&key, &CHALLENGE, &parsed.to_bytes());
    let signer = SigningKey::from_slice(&[LEAF_SEED; 32]).unwrap();
    let prehashed: Signature = signer.sign_prehash(&CHALLENGE).unwrap();
    refused(&key, &CHALLENGE, prehashed.to_der().as_bytes());
}

// --- Pinned values ---

#[test]
fn the_pinned_roots_are_googles() {
    let digests = super::GOOGLE_ROOTS.map(|root| hex::encode(Sha256::digest(root)));
    assert_eq!(
        digests,
        [
            "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc",
            "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0",
        ]
    );
    let roots = google_roots().unwrap();
    assert_eq!(roots.len(), 2);
    assert_ne!(roots[0], roots[1]);
    assert_eq!(TrustedRoot::from_der(&[]), Err(CertificateEncoding));
}

#[test]
fn the_expected_app_is_the_one_our_certificate_signs() {
    let certificate = include_bytes!("../../data/alfonso-android-signing-certificate.der");
    let app = expected_app();
    assert_eq!(app.package, "io.cortexkit.alfonso");
    assert_eq!(
        app.signing_digests,
        [<[u8; 32]>::from(Sha256::digest(certificate))]
    );
    assert_eq!(
        hex::encode(app.signing_digests[0]),
        "342c61275f6bfae53c8572014b2259beebffb135003cece9f274ac6a1c673c0d"
    );
}

#[test]
fn refusals_use_the_words_that_the_phone_knows() {
    let words = |errors: &[Error]| -> HashSet<&str> {
        errors
            .iter()
            .map(|error| error.refusal().as_str())
            .collect()
    };
    assert_eq!(
        words(&[DeviceUnlocked, BootNotVerified]),
        HashSet::from(["unlocked"])
    );
    assert_eq!(
        words(&[
            UntrustedRoot,
            SoftwareKey,
            MixedSecurityLevels,
            NoRootOfTrust
        ]),
        HashSet::from(["not_hardware"])
    );
    assert_eq!(words(&[Revoked]), HashSet::from(["revoked"]));
    assert_eq!(
        words(&[NoApplicationId, Package, SigningDigest]),
        HashSet::from(["other_app"])
    );
    assert_eq!(
        words(&[
            Challenge,
            ContinuesAfterKey,
            Expired,
            KeyDescriptionEncoding
        ]),
        HashSet::from(["invalid"])
    );
    assert_eq!(Refusal::Invalid.as_str(), "invalid");
    assert_eq!(DeviceUnlocked.to_string(), "DeviceUnlocked");
}
