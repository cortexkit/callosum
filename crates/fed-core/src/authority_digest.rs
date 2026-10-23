//! Canonical authority-digest construction for durable policy comparison.
//!
//! The byte grammar here is a cross-implementation contract, not an internal
//! choice: another implementation computing these digests from the same inputs
//! must get the same bytes, so the length prefixes, orderings and integer
//! widths below are fixed rather than improvable. The golden vectors in
//! `test-vectors/authority-digests/` are the shared artifact that holds both
//! sides to it.
//!
//! `F12-*` markers name invariants of the org-authority design note
//! (`f12-authority-domains.md`), which is kept with the internal design
//! documents and is not part of this repository. Nothing here depends on
//! reading it: the byte grammar is fixed by this module and pinned by the
//! golden vectors above, which are what another implementation must match.

use std::cmp::Ordering;

use crate::profile::ExposeEntry;

/// The largest exposure set accepted from one authority claim.
pub const MAX_EXPOSURE_ENTRIES: usize = 256;

/// The fixed width of each authority digest.
pub const DIGEST_BYTES: usize = 32;

const EXPOSURE_DOMAIN: &[u8] = b"ck-fed/exposure-set/v1";
const PAYLOAD_DOMAIN: &[u8] = b"ck-fed/authority-payload/v1";

/// A 32-byte BLAKE3 authority digest.
pub type Digest = [u8; DIGEST_BYTES];

/// The kind byte used when canonically encoding an exposure entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExposureKind {
    Tool = 0,
    Operation = 1,
}

impl ExposureKind {
    fn from_entry(entry: &ExposeEntry) -> (&str, Self, &str) {
        match entry {
            ExposeEntry::Tool { module, tool } => (module, Self::Tool, tool),
            ExposeEntry::Operation { module, operation } => (module, Self::Operation, operation),
        }
    }
}

/// The policy fields covered by the authority-payload digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityPayload<'a> {
    pub role: &'a str,
    pub ceiling_tier: u8,
    pub ceiling_credential: u8,
    pub ceiling_financial: u8,
}

/// A validated exposure-set digest plus the bytes that were hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureSetDigest {
    hash: Digest,
    canonical_bytes: Vec<u8>,
    entry_count: u32,
}

impl ExposureSetDigest {
    /// Returns the digest used as the exposure-set deduplication key.
    pub fn hash(&self) -> &Digest {
        &self.hash
    }

    /// Returns the complete, domain-separated BLAKE3 preimage.
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    /// Returns the number of source entries represented by the canonical bytes.
    pub fn entry_count(&self) -> u32 {
        self.entry_count
    }

    /// Checks a row selected by this hash before that row is reused.
    ///
    /// The stored canonical bytes and count must match the candidate as required
    /// by F12-HASH-VERIFY.
    pub fn matches_stored(
        &self,
        stored_hash: &Digest,
        stored_entry_count: u32,
        stored_canonical_bytes: &[u8],
    ) -> bool {
        self.hash == *stored_hash
            && self.entry_count == stored_entry_count
            && self.canonical_bytes == stored_canonical_bytes
    }
}

/// A validated authority-payload digest plus the bytes that were hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityPayloadDigest {
    hash: Digest,
    canonical_bytes: Vec<u8>,
}

impl AuthorityPayloadDigest {
    /// Returns the digest used for policy equality and conflict detection.
    pub fn hash(&self) -> &Digest {
        &self.hash
    }

    /// Returns the complete, domain-separated BLAKE3 preimage.
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }
}

/// A claim cannot be canonically represented under the authority digest grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestError {
    TooManyExposureEntries {
        actual: usize,
    },
    DuplicateExposureEntry {
        module: String,
        kind: ExposureKind,
        name: String,
    },
    InvalidCeilingTier {
        actual: u8,
    },
    InvalidCeilingCredential {
        actual: u8,
    },
    InvalidCeilingFinancial {
        actual: u8,
    },
    StringTooLong {
        field: &'static str,
        actual: usize,
    },
}

impl std::fmt::Display for DigestError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyExposureEntries { actual } => write!(
                formatter,
                "authority exposure has {actual} entries, exceeding {MAX_EXPOSURE_ENTRIES}"
            ),
            Self::DuplicateExposureEntry { module, kind, name } => {
                write!(
                    formatter,
                    "duplicate {kind:?} exposure entry ({module}, {name})"
                )
            }
            Self::InvalidCeilingTier { actual } => {
                write!(formatter, "invalid authority ceiling tier {actual}")
            }
            Self::InvalidCeilingCredential { actual } => {
                write!(formatter, "invalid authority credential ceiling {actual}")
            }
            Self::InvalidCeilingFinancial { actual } => {
                write!(formatter, "invalid authority financial ceiling {actual}")
            }
            Self::StringTooLong { field, actual } => {
                write!(
                    formatter,
                    "{field} length {actual} cannot fit the digest grammar"
                )
            }
        }
    }
}

impl std::error::Error for DigestError {}

/// Builds the canonical exposure-set preimage and its domain-separated digest.
pub fn digest_exposure_set(entries: &[ExposeEntry]) -> Result<ExposureSetDigest, DigestError> {
    if entries.len() > MAX_EXPOSURE_ENTRIES {
        return Err(DigestError::TooManyExposureEntries {
            actual: entries.len(),
        });
    }

    let mut sorted_entries = entries
        .iter()
        .map(|entry| {
            let (module, kind, name) = ExposureKind::from_entry(entry);
            (module, kind, name)
        })
        .collect::<Vec<_>>();
    sorted_entries.sort_unstable_by(compare_exposure_entries);

    for adjacent in sorted_entries.windows(2) {
        if adjacent[0] == adjacent[1] {
            let (module, kind, name) = adjacent[0];
            return Err(DigestError::DuplicateExposureEntry {
                module: module.to_owned(),
                kind,
                name: name.to_owned(),
            });
        }
    }

    let mut canonical_bytes = Vec::new();
    canonical_bytes.extend_from_slice(EXPOSURE_DOMAIN);
    canonical_bytes.push(0);
    write_u32(
        &mut canonical_bytes,
        sorted_entries.len(),
        "exposure entry count",
    )?;
    for (module, kind, name) in sorted_entries {
        write_string(&mut canonical_bytes, module, "exposure module")?;
        canonical_bytes.push(kind as u8);
        write_string(&mut canonical_bytes, name, "exposure name")?;
    }

    Ok(ExposureSetDigest {
        hash: *blake3::hash(&canonical_bytes).as_bytes(),
        canonical_bytes,
        entry_count: entries.len() as u32,
    })
}

/// Builds the canonical authority-payload preimage and its domain-separated digest.
pub fn digest_authority_payload(
    payload: AuthorityPayload<'_>,
    exposure: &ExposureSetDigest,
) -> Result<AuthorityPayloadDigest, DigestError> {
    digest_authority_payload_from_exposure_hash(payload, exposure.hash())
}

/// Reconstruct a payload digest from an exposure hash already validated against
/// its canonical exposure set. Policy validation and the byte grammar stay here.
pub fn digest_authority_payload_from_exposure_hash(
    payload: AuthorityPayload<'_>,
    exposure_hash: &Digest,
) -> Result<AuthorityPayloadDigest, DigestError> {
    validate_payload(payload)?;

    let mut canonical_bytes = Vec::new();
    canonical_bytes.extend_from_slice(PAYLOAD_DOMAIN);
    canonical_bytes.push(0);
    write_string(&mut canonical_bytes, payload.role, "role")?;
    canonical_bytes.push(payload.ceiling_tier);
    canonical_bytes.push(payload.ceiling_credential);
    canonical_bytes.push(payload.ceiling_financial);
    canonical_bytes.extend_from_slice(exposure_hash);

    Ok(AuthorityPayloadDigest {
        hash: *blake3::hash(&canonical_bytes).as_bytes(),
        canonical_bytes,
    })
}

fn compare_exposure_entries(
    left: &(&str, ExposureKind, &str),
    right: &(&str, ExposureKind, &str),
) -> Ordering {
    left.0
        .as_bytes()
        .cmp(right.0.as_bytes())
        .then_with(|| left.1.cmp(&right.1))
        .then_with(|| left.2.as_bytes().cmp(right.2.as_bytes()))
}

fn validate_payload(payload: AuthorityPayload<'_>) -> Result<(), DigestError> {
    if !(1..=5).contains(&payload.ceiling_tier) {
        return Err(DigestError::InvalidCeilingTier {
            actual: payload.ceiling_tier,
        });
    }
    if !matches!(payload.ceiling_credential, 0 | 1) {
        return Err(DigestError::InvalidCeilingCredential {
            actual: payload.ceiling_credential,
        });
    }
    if !matches!(payload.ceiling_financial, 0 | 1) {
        return Err(DigestError::InvalidCeilingFinancial {
            actual: payload.ceiling_financial,
        });
    }
    Ok(())
}

fn write_string(
    destination: &mut Vec<u8>,
    value: &str,
    field: &'static str,
) -> Result<(), DigestError> {
    write_u32(destination, value.len(), field)?;
    destination.extend_from_slice(value.as_bytes());
    Ok(())
}

fn write_u32(
    destination: &mut Vec<u8>,
    value: usize,
    field: &'static str,
) -> Result<(), DigestError> {
    let value = u32::try_from(value).map_err(|_| DigestError::StringTooLong {
        field,
        actual: value,
    })?;
    destination.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposure_hash_payload_helper_preserves_frozen_digest_bytes() {
        let exposure = digest_exposure_set(&[]).unwrap();
        let payload = AuthorityPayload {
            role: "observer",
            ceiling_tier: 1,
            ceiling_credential: 0,
            ceiling_financial: 0,
        };
        let original = digest_authority_payload(payload, &exposure).unwrap();
        let reconstructed =
            digest_authority_payload_from_exposure_hash(payload, exposure.hash()).unwrap();
        assert_eq!(reconstructed, original);
        assert_eq!(
            hex::encode(reconstructed.hash()),
            "d02227c3779c62eb6612b4bd9e93dc39b10f9bf6217ecd723e9a993d4925521e"
        );
        assert_eq!(hex::encode(reconstructed.canonical_bytes()), "636b2d6665642f617574686f726974792d7061796c6f61642f763100000000086f627365727665720100004b20e2b16019b57a3505b227c9447fd7e8e69515caefa54b3294ae2939f08eb0");
    }

    fn tool(module: &str, name: &str) -> ExposeEntry {
        ExposeEntry::Tool {
            module: module.to_owned(),
            tool: name.to_owned(),
        }
    }

    fn operation(module: &str, name: &str) -> ExposeEntry {
        ExposeEntry::Operation {
            module: module.to_owned(),
            operation: name.to_owned(),
        }
    }

    fn valid_payload() -> AuthorityPayload<'static> {
        AuthorityPayload {
            role: "operator",
            ceiling_tier: 3,
            ceiling_credential: 1,
            ceiling_financial: 0,
        }
    }

    #[test]
    fn exposure_entries_sort_by_module_kind_and_name() {
        let first = digest_exposure_set(&[
            operation("zeta", "read"),
            tool("alpha", "write"),
            operation("alpha", "read"),
            tool("alpha", "read"),
        ])
        .unwrap();
        let second = digest_exposure_set(&[
            tool("alpha", "read"),
            operation("alpha", "read"),
            tool("alpha", "write"),
            operation("zeta", "read"),
        ])
        .unwrap();

        assert_eq!(first, second);
    }

    #[test]
    fn duplicate_entries_refuse_but_distinct_entries_succeed() {
        assert!(digest_exposure_set(&[tool("inventory", "read")]).is_ok());
        assert_eq!(
            digest_exposure_set(&[tool("inventory", "read"), tool("inventory", "read"),]),
            Err(DigestError::DuplicateExposureEntry {
                module: "inventory".to_owned(),
                kind: ExposureKind::Tool,
                name: "read".to_owned(),
            })
        );
        assert!(
            digest_exposure_set(&[tool("inventory", "read"), operation("inventory", "read"),])
                .is_ok()
        );
    }

    #[test]
    fn exposure_entry_limit_refuses_but_boundary_succeeds() {
        let boundary = (0..MAX_EXPOSURE_ENTRIES)
            .map(|index| tool("boundary", &format!("tool-{index:03}")))
            .collect::<Vec<_>>();
        let overflow = (0..=MAX_EXPOSURE_ENTRIES)
            .map(|index| tool("boundary", &format!("tool-{index:03}")))
            .collect::<Vec<_>>();

        assert!(digest_exposure_set(&boundary).is_ok());
        assert_eq!(
            digest_exposure_set(&overflow),
            Err(DigestError::TooManyExposureEntries {
                actual: MAX_EXPOSURE_ENTRIES + 1,
            })
        );
    }

    #[test]
    fn invalid_payload_values_refuse_but_valid_payload_succeeds() {
        let exposure = digest_exposure_set(&[tool("inventory", "read")]).unwrap();
        assert!(digest_authority_payload(valid_payload(), &exposure).is_ok());

        assert_eq!(
            digest_authority_payload(
                AuthorityPayload {
                    ceiling_tier: 0,
                    ..valid_payload()
                },
                &exposure,
            ),
            Err(DigestError::InvalidCeilingTier { actual: 0 })
        );
        assert_eq!(
            digest_authority_payload(
                AuthorityPayload {
                    ceiling_credential: 2,
                    ..valid_payload()
                },
                &exposure,
            ),
            Err(DigestError::InvalidCeilingCredential { actual: 2 })
        );
        assert_eq!(
            digest_authority_payload(
                AuthorityPayload {
                    ceiling_financial: 2,
                    ..valid_payload()
                },
                &exposure,
            ),
            Err(DigestError::InvalidCeilingFinancial { actual: 2 })
        );
    }

    #[test]
    fn length_prefix_rejects_lengths_outside_the_wire_width() {
        let mut destination = Vec::new();
        assert!(write_u32(&mut destination, 4, "test").is_ok());
        assert_eq!(destination, 4_u32.to_be_bytes());

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            write_u32(&mut destination, u32::MAX as usize + 1, "test"),
            Err(DigestError::StringTooLong {
                field: "test",
                actual: u32::MAX as usize + 1,
            })
        );
    }

    #[derive(serde::Deserialize)]
    struct GoldenFile {
        version: u8,
        vectors: Vec<GoldenVector>,
    }

    #[derive(serde::Deserialize)]
    struct GoldenVector {
        name: String,
        role: String,
        ceiling_tier: u8,
        ceiling_credential: u8,
        ceiling_financial: u8,
        entries: Vec<GoldenEntry>,
        #[serde(default)]
        entry_series: Option<GoldenEntrySeries>,
        #[serde(default)]
        exposure_preimage_hex: Option<String>,
        exposure_hash_hex: String,
        #[serde(default)]
        payload_preimage_hex: Option<String>,
        payload_hash_hex: String,
    }

    #[derive(serde::Deserialize)]
    struct GoldenEntry {
        module: String,
        kind: String,
        name: String,
    }

    #[derive(serde::Deserialize)]
    struct GoldenEntrySeries {
        module: String,
        kind: String,
        name_prefix: String,
        count: usize,
        zero_pad_width: usize,
    }

    fn golden_vectors() -> GoldenFile {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/authority-digests/v1.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn vector_entries(vector: &GoldenVector) -> Vec<ExposeEntry> {
        let mut entries = vector
            .entries
            .iter()
            .map(|entry| vector_entry(&entry.module, &entry.kind, &entry.name))
            .collect::<Vec<_>>();
        if let Some(series) = &vector.entry_series {
            assert!(
                vector.entries.is_empty(),
                "series vectors have no literal entries"
            );
            entries.extend((0..series.count).map(|index| {
                vector_entry(
                    &series.module,
                    &series.kind,
                    &format!(
                        "{}{index:0width$}",
                        series.name_prefix,
                        width = series.zero_pad_width
                    ),
                )
            }));
        }
        entries
    }

    fn vector_entry(module: &str, kind: &str, name: &str) -> ExposeEntry {
        match kind {
            "tool" => tool(module, name),
            "operation" => operation(module, name),
            unexpected => panic!("unknown golden-vector exposure kind {unexpected}"),
        }
    }

    fn vector_payload(vector: &GoldenVector) -> AuthorityPayload<'_> {
        AuthorityPayload {
            role: &vector.role,
            ceiling_tier: vector.ceiling_tier,
            ceiling_credential: vector.ceiling_credential,
            ceiling_financial: vector.ceiling_financial,
        }
    }

    fn decode_digest(encoded: &str) -> Digest {
        hex::decode(encoded).unwrap().try_into().unwrap()
    }

    fn vector_named<'a>(vectors: &'a [GoldenVector], name: &str) -> &'a GoldenVector {
        vectors
            .iter()
            .find(|vector| vector.name == name)
            .unwrap_or_else(|| panic!("missing golden vector {name}"))
    }

    /// F12-HASH-DOMAINSEP: frozen vectors pin both domain-separated digests.
    #[test]
    fn digest_golden_vectors_pin_both_domains() {
        let golden = golden_vectors();
        assert_eq!(golden.version, 1);
        for vector in &golden.vectors {
            let exposure = digest_exposure_set(&vector_entries(vector)).unwrap();
            let payload = digest_authority_payload(vector_payload(vector), &exposure).unwrap();

            assert_eq!(*exposure.hash(), decode_digest(&vector.exposure_hash_hex));
            assert_eq!(*payload.hash(), decode_digest(&vector.payload_hash_hex));
        }
    }

    /// F12-HASH-GRAMMAR: vectors and near misses pin the producer byte grammar.
    #[test]
    fn hash_grammar_golden_vectors() {
        let golden = golden_vectors();
        for vector in &golden.vectors {
            let exposure = digest_exposure_set(&vector_entries(vector)).unwrap();
            let payload = digest_authority_payload(vector_payload(vector), &exposure).unwrap();
            if let Some(expected) = &vector.exposure_preimage_hex {
                assert_eq!(exposure.canonical_bytes(), hex::decode(expected).unwrap());
            }
            if let Some(expected) = &vector.payload_preimage_hex {
                assert_eq!(payload.canonical_bytes(), hex::decode(expected).unwrap());
            }
        }

        let terminator = vector_named(&golden.vectors, "terminator-framing");
        let terminator_entries = vector_entries(terminator);
        let correct_terminator_digest = digest_exposure_set(&terminator_entries).unwrap();
        let (module, kind, name) = ExposureKind::from_entry(&terminator_entries[0]);
        let mut terminator_framed = Vec::new();
        terminator_framed.extend_from_slice(EXPOSURE_DOMAIN);
        terminator_framed.push(0);
        terminator_framed.extend_from_slice(&(terminator_entries.len() as u32).to_be_bytes());
        terminator_framed.extend_from_slice(module.as_bytes());
        terminator_framed.push(0);
        terminator_framed.push(kind as u8);
        terminator_framed.extend_from_slice(name.as_bytes());
        terminator_framed.push(0);
        assert_ne!(
            *correct_terminator_digest.hash(),
            *blake3::hash(&terminator_framed).as_bytes()
        );

        let boundary = vector_named(&golden.vectors, "boundary-256");
        let boundary_entries = vector_entries(boundary);
        assert_eq!(boundary_entries.len(), MAX_EXPOSURE_ENTRIES);
        let boundary_digest = digest_exposure_set(&boundary_entries).unwrap();
        let mut little_endian_count = boundary_digest.canonical_bytes().to_vec();
        let count_start = EXPOSURE_DOMAIN.len() + 1;
        little_endian_count[count_start..count_start + 4]
            .copy_from_slice(&(boundary_entries.len() as u32).to_le_bytes());
        assert_ne!(
            *boundary_digest.hash(),
            *blake3::hash(&little_endian_count).as_bytes()
        );

        let tool_vector = vector_named(&golden.vectors, "same-pair-tool");
        let operation_vector = vector_named(&golden.vectors, "same-pair-operation");
        let tool_digest = digest_exposure_set(&vector_entries(tool_vector)).unwrap();
        let operation_digest = digest_exposure_set(&vector_entries(operation_vector)).unwrap();
        assert_ne!(tool_digest.hash(), operation_digest.hash());
        assert_ne!(
            digest_authority_payload(vector_payload(tool_vector), &tool_digest)
                .unwrap()
                .hash(),
            digest_authority_payload(vector_payload(operation_vector), &operation_digest)
                .unwrap()
                .hash()
        );
    }

    /// F12-HASH-VERIFY: a matching hash is not enough to reuse stored exposure bytes.
    #[test]
    fn exposure_hash_hit_verifies_stored_bytes() {
        let digest = digest_exposure_set(&[tool("inventory", "read")]).unwrap();
        assert!(digest.matches_stored(
            digest.hash(),
            digest.entry_count(),
            digest.canonical_bytes(),
        ));

        let mut wrong_hash = *digest.hash();
        wrong_hash[0] ^= 1;
        assert!(!digest.matches_stored(
            &wrong_hash,
            digest.entry_count(),
            digest.canonical_bytes(),
        ));
        assert!(!digest.matches_stored(
            digest.hash(),
            digest.entry_count() + 1,
            digest.canonical_bytes(),
        ));
        let mut wrong_bytes = digest.canonical_bytes().to_vec();
        *wrong_bytes.last_mut().unwrap() ^= 1;
        assert!(!digest.matches_stored(digest.hash(), digest.entry_count(), &wrong_bytes));
    }
}
