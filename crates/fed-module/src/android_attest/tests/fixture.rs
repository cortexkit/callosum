//! Builds certificate chains like those of real phones, but below a root made
//! here, so that a test can change one thing at a time. The DER is written by
//! hand, independently of the code that reads it.

use p256::ecdsa::{signature::Signer, Signature, SigningKey};

use super::super::{
    verify_attestation, AndroidAttestError, Attestation, ExpectedApp, KeyProfile, StatusList,
    TrustedRoot, VerifiedKey,
};

pub(crate) const DAY: u64 = 24 * 60 * 60;
/// 1 January 2030, when the provisioned chain is fresh.
pub(crate) const NOW: u64 = 1_893_456_000;
pub(crate) const CHALLENGE: [u8; 32] = [0xc4; 32];
pub(crate) const PACKAGE: &str = "io.example.phone";
pub(crate) const DIGEST: [u8; 32] = [0xd1; 32];
pub(crate) const OTHER_DIGEST: [u8; 32] = [0xd2; 32];
pub(crate) const BOOT_KEY: [u8; 32] = [0xb0; 32];
pub(crate) const BOOT_HASH: [u8; 32] = [0xb1; 32];

pub(crate) const SOFTWARE: u8 = 0;
pub(crate) const TRUSTED_ENVIRONMENT: u8 = 1;
pub(crate) const STRONG_BOX: u8 = 2;

const ATTESTATION_OID: &[u8] = &[0x2b, 6, 1, 4, 1, 0xd6, 0x79, 2, 1, 17];
const PROVISIONING_OID: &[u8] = &[0x2b, 6, 1, 4, 1, 0xd6, 0x79, 2, 1, 30];

pub(crate) fn tlv(tag: &[u8], content: &[u8]) -> Vec<u8> {
    let mut encoded = tag.to_vec();
    match content.len() {
        length @ 0..=0x7f => encoded.push(length as u8),
        length @ 0x80..=0xff => encoded.extend([0x81, length as u8]),
        length => encoded.extend([0x82, (length >> 8) as u8, length as u8]),
    }
    encoded.extend_from_slice(content);
    encoded
}

pub(crate) fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[0x30], &parts.concat())
}

pub(crate) fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[0x31], &parts.concat())
}

pub(crate) fn octets(bytes: &[u8]) -> Vec<u8> {
    tlv(&[0x04], bytes)
}

pub(crate) fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub(crate) fn enumerated(value: u8) -> Vec<u8> {
    vec![0x0a, 1, value]
}

pub(crate) fn boolean(value: u8) -> Vec<u8> {
    vec![0x01, 1, value]
}

pub(crate) fn integer(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
    let mut content = bytes[start..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    tlv(&[0x02], &content)
}

/// An explicit context tag with any number.
pub(crate) fn tagged(number: u32, inner: &[u8]) -> Vec<u8> {
    let tag = match number {
        0..=30 => vec![0xa0 | number as u8],
        31..=127 => vec![0xbf, number as u8],
        _ => vec![0xbf, 0x80 | (number >> 7) as u8, (number & 0x7f) as u8],
    };
    tlv(&tag, inner)
}

fn oid(bytes: &[u8]) -> Vec<u8> {
    tlv(&[0x06], bytes)
}

fn extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if critical { boolean(0xff) } else { Vec::new() };
    sequence(&[oid(id), critical, octets(value)])
}

/// A name of `(last arc of 2.5.4.x, value)` attributes.
fn name(attributes: &[(u8, &str)]) -> Vec<u8> {
    let parts: Vec<_> = attributes
        .iter()
        .map(|(arc, value)| {
            set(&[sequence(&[
                oid(&[0x55, 4, *arc]),
                tlv(&[0x0c], value.as_bytes()),
            ])])
        })
        .collect();
    sequence(&parts)
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

pub(crate) fn public_key(seed: u8) -> [u8; 65] {
    signing_key(seed)
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

pub(crate) fn sign(seed: u8, message: &[u8]) -> Vec<u8> {
    let signature: Signature = signing_key(seed).sign(message);
    signature.to_der().as_bytes().to_vec()
}

#[derive(Clone)]
pub(crate) struct CertificateSpec {
    /// The content bytes of the INTEGER.
    pub(crate) serial: Vec<u8>,
    pub(crate) subject: Vec<u8>,
    pub(crate) issuer: Vec<u8>,
    pub(crate) not_before: &'static str,
    pub(crate) not_after: &'static str,
    /// Seeds of the certified key and of the key that signs the certificate.
    pub(crate) key: u8,
    pub(crate) signer: u8,
    /// Replaces the bytes of the certified key.
    pub(crate) point: Option<Vec<u8>>,
    /// `cA` of the basic constraints; without them if `None`.
    pub(crate) may_issue: Option<bool>,
    pub(crate) path_length: Option<u8>,
    /// First byte of the key usage bits: 0x04 is keyCertSign, 0x80
    /// digitalSignature.
    pub(crate) key_usage: Option<u8>,
    pub(crate) attested: Option<KeySpec>,
    pub(crate) provisioning: bool,
    pub(crate) extra: Vec<Vec<u8>>,
}

impl CertificateSpec {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let ecdsa_sha256 = sequence(&[oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2])]);
        let mut extensions = self.extra.clone();
        if let Some(may_issue) = self.may_issue {
            let mut fields = Vec::new();
            if may_issue {
                fields.push(boolean(0xff));
            }
            if let Some(length) = self.path_length {
                fields.push(integer(length.into()));
            }
            extensions.push(extension(&[0x55, 0x1d, 19], true, &sequence(&fields)));
        }
        if let Some(bits) = self.key_usage {
            let unused = bits.trailing_zeros() as u8;
            extensions.push(extension(
                &[0x55, 0x1d, 15],
                true,
                &tlv(&[0x03], &[unused, bits]),
            ));
        }
        if let Some(key) = &self.attested {
            extensions.push(extension(ATTESTATION_OID, false, &key.encode()));
        }
        if self.provisioning {
            // The CBOR map {1: 8}: eight certificates issued.
            extensions.push(extension(PROVISIONING_OID, false, &[0xa1, 1, 8]));
        }
        let point = self
            .point
            .clone()
            .unwrap_or_else(|| public_key(self.key).to_vec());
        let mut fields = vec![
            tagged(0, &integer(2)),
            tlv(&[0x02], &self.serial),
            ecdsa_sha256.clone(),
            self.issuer.clone(),
            sequence(&[
                tlv(&[0x18], self.not_before.as_bytes()),
                tlv(&[0x18], self.not_after.as_bytes()),
            ]),
            self.subject.clone(),
            sequence(&[
                sequence(&[
                    oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]),
                    oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]),
                ]),
                tlv(&[0x03], &[&[0][..], &point].concat()),
            ]),
        ];
        if !extensions.is_empty() {
            fields.push(tagged(3, &sequence(&extensions)));
        }
        let signed = sequence(&fields);
        let signature = [&[0][..], &sign(self.signer, &signed)].concat();
        sequence(&[signed, ecdsa_sha256, tlv(&[0x03], &signature)])
    }
}

/// An extension that no part of the verifier knows.
pub(crate) fn unknown_extension(critical: bool) -> Vec<u8> {
    extension(&[0x2b, 6, 1, 4, 1, 0x82, 0x37, 1], critical, &null())
}

pub(crate) fn second_key_description(key: &KeySpec) -> Vec<u8> {
    extension(ATTESTATION_OID, false, &key.encode())
}

pub(crate) type Entries = Vec<(u32, Vec<u8>)>;

#[derive(Clone)]
pub(crate) struct KeySpec {
    pub(crate) attestation_level: u8,
    pub(crate) keymint_level: u8,
    pub(crate) challenge: Vec<u8>,
    pub(crate) software: Entries,
    pub(crate) hardware: Entries,
    /// Bytes after the last of the eight fields, inside the sequence.
    pub(crate) trailing: Vec<u8>,
}

impl KeySpec {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let list = |entries: &Entries| {
            let parts: Vec<_> = entries
                .iter()
                .map(|(number, value)| tagged(*number, value))
                .collect();
            sequence(&parts)
        };
        sequence(&[
            integer(400),
            enumerated(self.attestation_level),
            integer(400),
            enumerated(self.keymint_level),
            octets(&self.challenge),
            octets(b""),
            list(&self.software),
            list(&self.hardware),
            self.trailing.clone(),
        ])
    }
}

pub(crate) fn put(entries: &mut Entries, number: u32, value: Vec<u8>) {
    entries.retain(|(entry, _)| *entry != number);
    entries.push((number, value));
    entries.sort_by_key(|(entry, _)| *entry);
}

pub(crate) fn remove(entries: &mut Entries, number: u32) -> Vec<u8> {
    let index = entries
        .iter()
        .position(|(entry, _)| *entry == number)
        .unwrap();
    entries.remove(index).1
}

pub(crate) fn root_of_trust(locked: u8, boot_state: u8) -> Vec<u8> {
    sequence(&[
        octets(&BOOT_KEY),
        boolean(locked),
        enumerated(boot_state),
        octets(&BOOT_HASH),
    ])
}

pub(crate) fn package(name: &str) -> Vec<u8> {
    sequence(&[octets(name.as_bytes()), integer(41)])
}

pub(crate) fn application(packages: &[&str], digests: &[[u8; 32]]) -> Vec<u8> {
    let packages: Vec<_> = packages.iter().map(|name| package(name)).collect();
    let digests: Vec<_> = digests.iter().map(|digest| octets(digest)).collect();
    octets(&sequence(&[set(&packages), set(&digests)]))
}

/// A key as our app makes it for the release proof.
pub(crate) fn release_key() -> KeySpec {
    KeySpec {
        attestation_level: TRUSTED_ENVIRONMENT,
        keymint_level: TRUSTED_ENVIRONMENT,
        challenge: CHALLENGE.to_vec(),
        software: vec![
            (701, integer(1_893_456_000_000)),
            (709, application(&[PACKAGE], &[DIGEST])),
        ],
        hardware: vec![
            (1, set(&[integer(2)])),
            (2, integer(3)),
            (3, integer(256)),
            (5, set(&[integer(4)])),
            (10, integer(1)),
            (503, null()),
            (702, integer(0)),
            (704, root_of_trust(0xff, 0)),
            (705, integer(160_000)),
            (706, integer(202_912)),
            (718, integer(20_291_205)),
        ],
        trailing: Vec::new(),
    }
}

/// Turns a release key into one that asks for the person each time.
pub(crate) fn into_approval_key(key: &mut KeySpec) {
    remove(&mut key.hardware, 503);
    put(&mut key.hardware, 504, integer(3));
}

const LEAF_KEY: u8 = 0x11;
const ATTESTATION_KEY: u8 = 0x12;
const INTERMEDIATE_KEY: u8 = 0x13;
const SERVICE_KEY: u8 = 0x14;
const ROOT_KEY: u8 = 0x15;
pub(crate) const FOREIGN_KEY: u8 = 0x16;

fn issuing(
    serial: &[u8],
    subject: Vec<u8>,
    issuer: Vec<u8>,
    key: u8,
    signer: u8,
) -> CertificateSpec {
    CertificateSpec {
        serial: serial.to_vec(),
        subject,
        issuer,
        not_before: "20200101000000Z",
        not_after: "20400101000000Z",
        key,
        signer,
        point: None,
        may_issue: Some(true),
        path_length: None,
        key_usage: Some(0x04),
        attested: None,
        provisioning: false,
        extra: Vec::new(),
    }
}

fn leaf(issuer: Vec<u8>) -> CertificateSpec {
    CertificateSpec {
        serial: vec![1],
        subject: name(&[(3, "Android Keystore Key")]),
        issuer,
        not_before: "19700101000000Z",
        not_after: "20480101000000Z",
        key: LEAF_KEY,
        signer: ATTESTATION_KEY,
        point: None,
        may_issue: None,
        path_length: None,
        key_usage: Some(0x80),
        attested: Some(release_key()),
        provisioning: false,
        extra: Vec::new(),
    }
}

fn root() -> CertificateSpec {
    let subject = name(&[(5, "f00dfeed")]);
    // The top bit is set, so DER puts a sign byte in front.
    issuing(
        &[0, 0xca, 0x11],
        subject.clone(),
        subject,
        ROOT_KEY,
        ROOT_KEY,
    )
}

/// Everything that the verifier gets, ready to be changed by a test.
#[derive(Clone)]
pub(crate) struct Case {
    /// The key first, the root last.
    pub(crate) chain: Vec<CertificateSpec>,
    pub(crate) challenge: [u8; 32],
    pub(crate) digests: Vec<[u8; 32]>,
    pub(crate) now: u64,
    pub(crate) status: StatusList,
    pub(crate) profile: KeyProfile,
    pub(crate) roots: Vec<TrustedRoot>,
}

impl Case {
    fn new(chain: Vec<CertificateSpec>) -> Self {
        Self {
            chain,
            challenge: CHALLENGE,
            digests: vec![DIGEST],
            now: NOW,
            status: StatusList::default(),
            profile: KeyProfile::ReleaseProof,
            roots: vec![TrustedRoot::from_der(&root().encode()).unwrap()],
        }
    }

    /// Four certificates, like a phone whose maker installed the signing key.
    pub(crate) fn factory() -> Self {
        let maker = name(&[(5, "0a0a"), (12, "TEE")]);
        let series = name(&[(5, "0b0b"), (12, "TEE")]);
        Self::new(vec![
            leaf(series.clone()),
            issuing(
                &[0x54, 0x01],
                series,
                maker.clone(),
                ATTESTATION_KEY,
                INTERMEDIATE_KEY,
            ),
            issuing(
                &[3, 0x88],
                maker,
                root().subject,
                INTERMEDIATE_KEY,
                ROOT_KEY,
            ),
            root(),
        ])
    }

    /// Five certificates, like a phone that Google supplies with short-lived
    /// ones.
    pub(crate) fn provisioned() -> Self {
        let service = name(&[(3, "Droid CA2"), (10, "Google LLC")]);
        let batch = name(&[(3, "Droid CA3"), (10, "Google LLC")]);
        let phone = name(&[(3, "f165849e"), (10, "TEE")]);
        let mut attestation = issuing(
            &[0, 0xf1, 0x65],
            phone.clone(),
            batch.clone(),
            ATTESTATION_KEY,
            INTERMEDIATE_KEY,
        );
        attestation.not_before = "20291225000000Z";
        attestation.not_after = "20300110000000Z";
        attestation.provisioning = true;
        let mut intermediate = issuing(
            &[0x6e, 0x8e],
            batch,
            service.clone(),
            INTERMEDIATE_KEY,
            SERVICE_KEY,
        );
        intermediate.not_before = "20291201000000Z";
        intermediate.not_after = "20300210000000Z";
        let mut top = issuing(
            &[3, 0x88, 0x26],
            service,
            root().subject,
            SERVICE_KEY,
            ROOT_KEY,
        );
        top.path_length = Some(2);
        Self::new(vec![leaf(phone), attestation, intermediate, top, root()])
    }

    pub(crate) fn approval() -> Self {
        let mut case = Self::provisioned();
        case.profile = KeyProfile::Approval;
        into_approval_key(case.key());
        case
    }

    /// A second key, which asks nobody.
    pub(crate) fn tap() -> Self {
        let mut case = Self::provisioned();
        case.profile = KeyProfile::Tap;
        case
    }

    /// The statements about the attested key.
    pub(crate) fn key(&mut self) -> &mut KeySpec {
        self.chain[0].attested.as_mut().unwrap()
    }

    pub(crate) fn encode(&self) -> Vec<Vec<u8>> {
        self.chain.iter().map(CertificateSpec::encode).collect()
    }

    pub(crate) fn verify(&self) -> Result<VerifiedKey, AndroidAttestError> {
        self.verify_chain(&self.encode())
    }

    pub(crate) fn verify_chain(
        &self,
        chain: &[Vec<u8>],
    ) -> Result<VerifiedKey, AndroidAttestError> {
        verify_attestation(&Attestation {
            chain,
            challenge: &self.challenge,
            app: ExpectedApp {
                package: PACKAGE,
                signing_digests: &self.digests,
            },
            roots: &self.roots,
            now: self.now,
            status: &self.status,
            profile: self.profile,
        })
    }

    /// The attested key signs one more certificate that claims to be a key of
    /// the same kind.
    pub(crate) fn extend_after_key(&mut self) {
        let mut forged = self.chain[0].clone();
        self.chain[0].may_issue = Some(true);
        self.chain[0].key_usage = Some(0x04);
        forged.issuer = self.chain[0].subject.clone();
        forged.signer = LEAF_KEY;
        forged.key = FOREIGN_KEY;
        self.chain.insert(0, forged);
    }
}

pub(crate) fn leaf_public_key() -> [u8; 65] {
    public_key(LEAF_KEY)
}

pub(crate) const LEAF_SEED: u8 = LEAF_KEY;
