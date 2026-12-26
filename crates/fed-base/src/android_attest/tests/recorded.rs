//! Chains recorded from real phones, from the tests of Google's own verifier.
//! The JSON beside each one holds what Google reads from it.

use std::{collections::BTreeMap, path::PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;

use super::super::{
    chain::Chain,
    check_key_description, expected_app,
    extension::{tag, AuthorizationList, BootState, KeyDescription},
    google_roots, verify_with_challenge,
    AndroidAttestError::{self as Error, *},
    Attestation, ExpectedApp, KeyProfile, Provisioning, SecurityLevel, StatusList, TrustedRoot,
    VerifiedKey,
};
use x509_cert::{der::Decode, Certificate};

fn folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/android-key-attestation-v1/chains")
}

pub(super) fn chain(name: &str) -> Vec<Vec<u8>> {
    let pem = std::fs::read_to_string(folder().join(format!("{name}.pem"))).unwrap();
    pem.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .map(|part| {
            let (body, _) = part.split_once("-----END CERTIFICATE-----").unwrap();
            STANDARD
                .decode(body.split_whitespace().collect::<String>())
                .unwrap()
        })
        .collect()
}

fn description_bytes(certificate: &[u8]) -> Vec<u8> {
    Certificate::from_der(certificate)
        .unwrap()
        .tbs_certificate
        .extensions
        .unwrap()
        .into_iter()
        .find(|extension| extension.extn_id.to_string() == "1.3.6.1.4.1.11129.2.1.17")
        .unwrap()
        .extn_value
        .into_bytes()
}

/// Verifies a chain with whatever challenge and app it contains.
fn verify_as_recorded(
    chain: &[Vec<u8>],
    roots: &[TrustedRoot],
    now: u64,
) -> Result<VerifiedKey, Error> {
    let bytes = description_bytes(&chain[0]);
    let description = KeyDescription::parse(&bytes);
    let application = description
        .as_ref()
        .ok()
        .and_then(|description| description.software.application_id().unwrap());
    let package = application.as_ref().map_or("", |app| {
        std::str::from_utf8(app.packages.members[0].0).unwrap()
    });
    let digests: Vec<[u8; 32]> = application
        .iter()
        .flat_map(|app| &app.signing_digests.members)
        .map(|digest| (*digest).try_into().unwrap())
        .collect();
    verify_with_challenge(
        &Attestation {
            chain,
            challenge: &[0; 32],
            app: ExpectedApp {
                package,
                signing_digests: &digests,
            },
            roots,
            now,
            status: &StatusList::default(),
            profile: KeyProfile::ReleaseProof,
        },
        description.map_or(&[], |description| description.challenge),
    )
}

/// Seconds since 1970 at which the phone says it made the key.
fn created(chain: &[Vec<u8>]) -> u64 {
    let bytes = description_bytes(&chain[0]);
    let description = KeyDescription::parse(&bytes).unwrap();
    description.software.integer(701).unwrap().unwrap() / 1000
}

struct Recorded {
    name: &'static str,
    /// `None` if the chain ends in Android's software root.
    provisioning: Option<Provisioning>,
    /// Why the key itself is refused although challenge and app are the
    /// expected ones. These phones were made ready for Google's tests.
    refused: Error,
}

const fn recorded(
    name: &'static str,
    provisioning: Option<Provisioning>,
    refused: Error,
) -> Recorded {
    Recorded {
        name,
        provisioning,
        refused,
    }
}

const FACTORY: Option<Provisioning> = Some(Provisioning::Factory);
const GOOGLE: Option<Provisioning> = Some(Provisioning::Google);

const RECORDED: &[Recorded] = &[
    recorded("akita/sdk34/SB_RSA_NONE", GOOGLE, Algorithm),
    recorded("akita/sdk34/TEE_EC_NONE", GOOGLE, DeviceUnlocked),
    recorded("akita/sdk34/TEE_RSA_BASE+IMEI", GOOGLE, Algorithm),
    recorded("akita/sdk34/TEE_RSA_NONE", GOOGLE, Algorithm),
    recorded("akita/sdk34/TEE_RSA_NONE_USERAUTH", GOOGLE, Algorithm),
    recorded("blueline/sdk28/SB_RSA_NONE", FACTORY, Algorithm),
    recorded("blueline/sdk28/SB_RSA_NONE_USERAUTH", FACTORY, Algorithm),
    recorded("blueline/sdk28/TEE_EC_NONE", FACTORY, DeviceUnlocked),
    recorded("blueline/sdk28/TEE_RSA_BASE+IMEI", FACTORY, Algorithm),
    recorded("blueline/sdk28/TEE_RSA_NONE", FACTORY, Algorithm),
    recorded("caiman/sdk36/SB_EC_RKP", GOOGLE, Purpose),
    recorded("caiman/sdk36/TEE_EC_RKP", GOOGLE, Purpose),
    recorded("frankel/sdk37/TEE_EC_2026", GOOGLE, Purpose),
    recorded("marlin/sdk29/TEE_EC_NONE", None, UntrustedRoot),
    recorded("marlin/sdk29/TEE_RSA_NONE", None, UntrustedRoot),
    recorded("sony-xperia10-iii/sdk33/TEE_EC", FACTORY, Digest),
    recorded("tegu/sdk36/SB_EC_2026_ROOT", GOOGLE, Purpose),
    recorded("tegu/sdk36/TEE_EC_2026_ROOT", GOOGLE, Purpose),
    recorded("tegu/sdk37/TEE_MAX_USAGE_COUNT", GOOGLE, DeviceUnlocked),
    recorded("tegu/sdk37/TEE_TRUSTED_CONF", GOOGLE, DeviceUnlocked),
    recorded("tokay/sdk37/TEE_MLDSA_FACTORY", FACTORY, Algorithm),
    recorded("tokay/sdk37/TEE_MLDSA_RKP", GOOGLE, Algorithm),
    recorded("walleye/sdk27/TEE_EC_NONE", FACTORY, DeviceUnlocked),
];

#[test]
fn the_table_names_every_recorded_chain() {
    let mut found = Vec::new();
    let mut pending = vec![folder()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                let name = path.strip_prefix(folder()).unwrap().with_extension("");
                found.push(name.to_str().unwrap().replace('\\', "/"));
            }
        }
    }
    found.sort();
    let mut listed: Vec<_> = RECORDED.iter().map(|entry| entry.name).collect();
    listed.sort_unstable();
    assert_eq!(found, listed);
}

#[test]
fn recorded_chains_of_real_phones_reach_googles_roots() {
    let roots = google_roots().unwrap();
    for Recorded {
        name, provisioning, ..
    } in RECORDED
    {
        let encoded = chain(name);
        let checked = Chain::check(&encoded, &roots);
        let Some(expected) = provisioning else {
            assert!(matches!(checked, Err(UntrustedRoot)), "{name}");
            continue;
        };
        let checked = checked.unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(checked.provisioning, *expected, "{name}");
        assert_eq!(checked.serials().len(), encoded.len(), "{name}");
        assert_eq!(checked.serials()[0], "1", "{name}");
        assert_eq!(checked.check_validity(created(&encoded)), Ok(()), "{name}");
        // In 2045 every certificate of every chain has expired but the key's.
        let much_later = checked.check_validity(2_366_841_600);
        if *expected == Provisioning::Factory {
            assert_eq!(much_later, Ok(()), "{name}");
        } else {
            assert_eq!(much_later, Err(Expired), "{name}");
        }
    }
}

#[test]
fn recorded_keys_are_refused_for_the_way_the_tests_made_them() {
    let roots = google_roots().unwrap();
    for Recorded { name, refused, .. } in RECORDED {
        let encoded = chain(name);
        let result = verify_as_recorded(&encoded, &roots, created(&encoded));
        assert_eq!(result.map(|_| ()), Err(*refused), "{name}");
    }
}

/// An Android 10 phone with a locked bootloader, whose key has all the
/// properties of a release proof: the one recorded chain that is accepted as a
/// whole. It writes true as 0x01.
const ACCEPTED: &str = "invalid/malformed_rot_device_locked";

#[test]
fn a_recorded_key_with_the_right_properties_is_accepted() {
    let encoded = chain(ACCEPTED);
    let roots = google_roots().unwrap();
    let key = verify_as_recorded(&encoded, &roots, created(&encoded)).unwrap();
    let certificate = Certificate::from_der(&encoded[0]).unwrap();
    assert_eq!(
        key.public_key.as_slice(),
        certificate
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()
    );
    assert_eq!(
        key.serials,
        [
            "1",
            "870f4d1a1256e51b84461a1c203e0b0b",
            "c0980c69fe6efe2c50bb883efc4b5884",
            "d50ff25ba3f2d6b3",
        ]
    );
    assert_eq!(key.security_level, SecurityLevel::TrustedEnvironment);
    assert_eq!(key.provisioning, Provisioning::Factory);
    assert_eq!(key.os_version, Some(100_000));
    assert_eq!(key.os_patch_level, Some(202_207));
    assert!(key.written_loosely);

    for serial in &key.serials {
        let json = format!(r#"{{"entries": {{"{serial}": {{"status": "REVOKED"}}}}}}"#);
        let status = StatusList::parse(json.as_bytes()).unwrap();
        let checked = Chain::check(&encoded, &roots).unwrap();
        assert_eq!(checked.check_not_listed(&status), Err(Revoked));
    }
}

#[test]
fn our_expected_app_refuses_every_recorded_key() {
    let mut checked = 0;
    for name in RECORDED
        .iter()
        .map(|entry| entry.name)
        .chain([ACCEPTED, "invalid/tags_not_in_ascending_order"])
    {
        let bytes = description_bytes(&chain(name)[0]);
        let description = KeyDescription::parse(&bytes).unwrap();
        let application = description.software.application_id().unwrap().unwrap();
        let ours = expected_app();
        assert_ne!(
            application.packages.members[0].0,
            ours.package.as_bytes(),
            "{name}"
        );
        assert!(application
            .signing_digests
            .members
            .iter()
            .all(|digest| !ours
                .signing_digests
                .iter()
                .any(|allowed| allowed.as_slice() == *digest)));

        let result = check_key_description(
            &bytes,
            description.challenge,
            ours,
            KeyProfile::ReleaseProof,
        );
        let error = result.unwrap_err();
        // Earlier checks refuse the others, whatever the app.
        if [ACCEPTED, "sony-xperia10-iii/sdk33/TEE_EC"].contains(&name)
            || name.starts_with("caiman")
        {
            assert_eq!(error, Package, "{name}");
            checked += 1;
        }
    }
    assert_eq!(checked, 4);
}

/// No phone sent this chain as it stands: someone edited the key's certificate
/// afterwards, so its signature doesn't verify, and that's why it's refused. It
/// says nothing about how phones order their tags.
#[test]
fn an_edited_chain_with_unordered_tags_is_refused_for_its_signature() {
    let google = google_roots().unwrap();
    let encoded = chain("invalid/tags_not_in_ascending_order");
    let bytes = description_bytes(&encoded[0]);
    let description = KeyDescription::parse(&bytes).unwrap();
    assert!(description.hardware.written_loosely);
    assert_eq!(
        verify_as_recorded(&encoded, &google, created(&encoded)),
        Err(CertificateSignature)
    );
    let application = description.software.application_id().unwrap().unwrap();
    let app = ExpectedApp {
        package: "com.example.attestationcollector",
        signing_digests: &[application.signing_digests.members[0].try_into().unwrap()],
    };
    // Read without its signature, the order is accepted, and the next check
    // refuses the unlocked phone.
    assert_eq!(
        check_key_description(&bytes, description.challenge, app, KeyProfile::ReleaseProof),
        Err(DeviceUnlocked)
    );
}

#[test]
fn chains_made_by_googles_tests_are_refused() {
    let google = google_roots().unwrap();
    // They have an impossible count of issued certificates in the provisioning
    // information. Nothing here reads that count. The keys lack nearly every
    // property.
    for name in [
        "invalid/negative_certificates_issued",
        "invalid/out_of_bounds_certificates_issued",
    ] {
        let encoded = chain(name);
        // 14 October 2024, within the two weeks of the chain.
        let now = 1_728_864_000;
        assert_eq!(
            verify_as_recorded(&encoded, &google, now),
            Err(UntrustedRoot)
        );
        let own = [TrustedRoot::from_der(encoded.last().unwrap()).unwrap()];
        assert_eq!(verify_as_recorded(&encoded, &own, now), Err(Algorithm));
    }
}

#[test]
fn p256_issuers_may_sign_with_sha384() {
    let encoded = chain("p256_sha384_intermediate");
    let own = [TrustedRoot::from_der(&encoded[2]).unwrap()];
    let checked = Chain::check(&encoded, &own).unwrap();
    assert_eq!(checked.provisioning, Provisioning::Unknown);
    // Its key description is only a placeholder.
    assert_eq!(
        verify_as_recorded(&encoded, &own, 1_728_864_000),
        Err(KeyDescriptionEncoding)
    );
}

#[test]
fn a_key_shared_by_two_packages_is_refused() {
    let encoded = chain("allow_while_on_body");
    let bytes = description_bytes(&encoded[0]);
    let description = KeyDescription::parse(&bytes).unwrap();
    let hardware = &description.hardware;
    // Its sets are unsorted: verify before sign, SHA-512 before SHA-256.
    let purposes = hardware.integers(tag::PURPOSE).unwrap().unwrap();
    assert_eq!(purposes.members, [3, 2]);
    assert!(purposes.written_loosely);
    let digests = hardware.integers(tag::DIGEST).unwrap().unwrap();
    assert_eq!(digests.members, [6, 4]);
    assert_eq!(hardware.integer(tag::AUTH_TIMEOUT), Ok(Some(86_400)));

    let application = description.software.application_id().unwrap().unwrap();
    assert_eq!(application.packages.members.len(), 2);
    let digest: [u8; 32] = application.signing_digests.members[0].try_into().unwrap();
    for (package, _) in &application.packages.members {
        let app = ExpectedApp {
            package: std::str::from_utf8(package).unwrap(),
            signing_digests: &[digest],
        };
        assert_eq!(
            check_key_description(&bytes, description.challenge, app, KeyProfile::Approval),
            Err(Package)
        );
    }
}

// --- Comparison with the JSON ---

/// The tag number of each member of Google's JSON.
const TAGS: &[(&str, u32)] = &[
    ("purposes", 1),
    ("algorithms", 2),
    ("keySize", 3),
    ("digests", 5),
    ("paddings", 6),
    ("ecCurve", 10),
    ("mlDsaVariant", 11),
    ("rsaPublicExponent", 200),
    ("usageCountLimit", 405),
    ("noAuthRequired", 503),
    ("userAuthType", 504),
    ("authTimeout", 505),
    ("trustedUserPresenceRequired", 507),
    ("trustedConfirmationRequired", 508),
    ("creationDateTime", 701),
    ("origin", 702),
    ("rollbackResistant", 703),
    ("rootOfTrust", 704),
    ("osVersion", 705),
    ("osPatchLevel", 706),
    ("attestationApplicationId", 709),
    ("attestationIdBrand", 710),
    ("attestationIdDevice", 711),
    ("attestationIdProduct", 712),
    ("attestationIdImei", 714),
    ("attestationIdManufacturer", 716),
    ("attestationIdModel", 717),
    ("vendorPatchLevel", 718),
    ("bootPatchLevel", 719),
    ("attestationIdSecondImei", 723),
    ("moduleHash", 724),
];

fn text(value: impl ToString) -> Value {
    Value::String(value.to_string())
}

fn base64_text(bytes: &[u8]) -> Value {
    Value::String(STANDARD.encode(bytes))
}

fn sorted(mut values: Vec<Value>) -> Value {
    values.sort_by_key(Value::to_string);
    Value::Array(values)
}

fn level(level: SecurityLevel) -> Value {
    text(match level {
        SecurityLevel::Software => "SOFTWARE",
        SecurityLevel::TrustedEnvironment => "TRUSTED_ENVIRONMENT",
        SecurityLevel::StrongBox => "STRONG_BOX",
    })
}

/// A list in the form of Google's JSON.
fn list_json(list: &AuthorizationList<'_>) -> BTreeMap<String, Value> {
    TAGS.iter()
        .filter(|(_, number)| list.contains(*number))
        .map(|(name, number)| {
            let value = match number {
                1 | 5 | 6 => {
                    let set = list.integers(*number).unwrap().unwrap();
                    sorted(set.members.iter().map(text).collect())
                }
                503 | 507 | 508 | 703 => {
                    assert_eq!(list.flag(*number), Ok(true));
                    Value::Bool(true)
                }
                702 => {
                    assert_eq!(list.integer(702), Ok(Some(0)));
                    text("GENERATED")
                }
                704 => {
                    let root = list.root_of_trust().unwrap().unwrap();
                    let mut json = serde_json::json!({
                        "verifiedBootKey": base64_text(root.boot_key),
                        "deviceLocked": root.device_locked,
                        "verifiedBootState": match root.boot_state {
                            BootState::Verified => "VERIFIED",
                            BootState::SelfSigned => "SELF_SIGNED",
                            BootState::Unverified => "UNVERIFIED",
                            BootState::Failed => "FAILED",
                        },
                    });
                    if let Some(hash) = root.boot_hash {
                        json["verifiedBootHash"] = base64_text(hash);
                    }
                    json
                }
                709 => {
                    let app = list.application_id().unwrap().unwrap();
                    let packages = app.packages.members.iter().map(|(name, version)| {
                        serde_json::json!({
                            "name": std::str::from_utf8(name).unwrap(),
                            "version": version.to_string(),
                        })
                    });
                    let signatures = app.signing_digests.members.iter();
                    serde_json::json!({
                        "packages": sorted(packages.collect()),
                        "signatures": sorted(signatures.map(|bytes| base64_text(bytes)).collect()),
                    })
                }
                724 => base64_text(list.octets(*number).unwrap().unwrap()),
                710..=717 | 723 => {
                    let bytes = list.octets(*number).unwrap().unwrap();
                    text(std::str::from_utf8(bytes).unwrap())
                }
                _ => text(list.integer(*number).unwrap().unwrap()),
            };
            (name.to_string(), value)
        })
        .collect()
}

#[test]
fn parsed_values_equal_googles() {
    for Recorded { name, .. } in RECORDED {
        let json = std::fs::read_to_string(folder().join(format!("{name}.json"))).unwrap();
        // One of Google's files has comments.
        let json: String = json
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        let expected: Value = serde_json::from_str(&json).unwrap();
        let bytes = description_bytes(&chain(name)[0]);
        let parsed = KeyDescription::parse(&bytes).unwrap();
        let actual = serde_json::json!({
            "attestationVersion": text(parsed.attestation_version),
            "attestationSecurityLevel": level(parsed.attestation_level),
            "keyMintVersion": text(parsed.keymint_version),
            "keyMintSecurityLevel": level(parsed.keymint_level),
            "attestationChallenge": base64_text(parsed.challenge),
            "uniqueId": base64_text(parsed.unique_id),
            "softwareEnforced": list_json(&parsed.software),
            "hardwareEnforced": list_json(&parsed.hardware),
        });
        assert_eq!(actual, expected, "{name}");
    }
}
