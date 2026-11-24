//! Device identity: X25519 static keypairs and peer fingerprints (fed-wire §4).

use std::{
    error::Error,
    fmt, fs,
    io::{self, ErrorKind},
    path::Path,
    sync::Arc,
};

use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signer, SigningKey};
use rand::{random, rngs::OsRng, TryRngCore};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::io::Write;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Bytes in an X25519 public or private key.
pub const KEY_LEN: usize = 32;

/// Bytes in an Ed25519 private seed or public key.
pub const ED25519_KEY_LEN: usize = 32;

/// An Ed25519 verifying key in its 32-byte encoding.
pub type Ed25519Public = [u8; ED25519_KEY_LEN];

/// An Ed25519 signature in its 64-byte encoding.
pub type Signature = [u8; 64];

/// An X25519 result. The owned bytes are wiped on drop and never formatted.
pub struct SharedSecret(Zeroizing<[u8; KEY_LEN]>);

impl SharedSecret {
    /// Wrap the bytes returned by an X25519 operation.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrow the secret bytes without making another owned copy.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// A local key provider failed to supply usable key material or perform an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderError {
    /// This identity has no Ed25519 companion.
    MissingSigner,
    /// The required key is currently unavailable.
    Unavailable,
    /// The provider could not perform Diffie–Hellman.
    DhFailed,
    /// The provider could not sign the message.
    SigningFailed,
    /// The provider returned an all-zero Diffie–Hellman result.
    AllZeroSharedSecret,
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingSigner => "identity has no Ed25519 signing key",
            Self::Unavailable => "provider key is unavailable",
            Self::DhFailed => "provider could not perform X25519",
            Self::SigningFailed => "provider could not sign with Ed25519",
            Self::AllZeroSharedSecret => "provider returned an all-zero X25519 secret",
        })
    }
}

impl Error for ProviderError {}

/// Supplies a stable X25519 identity without exporting its private key.
///
/// These methods run synchronously inside handshakes and proof construction.
/// Implementations must not block; use key material that is already available.
pub trait IdentityProvider: Send + Sync {
    /// The static public key corresponding to the provider's DH operation.
    fn public_key(&self) -> PublicKey;

    /// Perform X25519 with a checked peer public key.
    fn dh(&self, peer_public: PublicKey) -> Result<SharedSecret, ProviderError>;
}

/// Supplies the Ed25519 key and signatures for cloud authentication.
///
/// Both methods run synchronously during proof construction and must not
/// block. Use key material that is already available.
pub trait CloudSigner: Send + Sync {
    /// Return the public key corresponding to the provider's signatures.
    fn public_key(&self) -> Result<Ed25519Public, ProviderError>;

    /// Sign the message with the provider's Ed25519 key.
    fn sign(&self, message: &[u8]) -> Result<Signature, ProviderError>;
}

impl<T: IdentityProvider + ?Sized> IdentityProvider for Arc<T> {
    fn public_key(&self) -> PublicKey {
        T::public_key(self)
    }

    fn dh(&self, peer_public: PublicKey) -> Result<SharedSecret, ProviderError> {
        T::dh(self, peer_public)
    }
}

impl<T: CloudSigner + ?Sized> CloudSigner for Arc<T> {
    fn public_key(&self) -> Result<Ed25519Public, ProviderError> {
        T::public_key(self)
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, ProviderError> {
        T::sign(self, message)
    }
}

pub(crate) fn reject_zero_secret(bytes: &[u8; KEY_LEN]) -> Result<(), ProviderError> {
    if bool::from(bytes.ct_eq(&[0; KEY_LEN])) {
        return Err(ProviderError::AllZeroSharedSecret);
    }
    Ok(())
}

/// Hex chars in a fingerprint: first 16 bytes (128 bits) of SHA-256(pubkey).
pub const FINGERPRINT_HEX_LEN: usize = 32;

const VERIFY_CODE_GROUPS: usize = 6;
const VERIFY_CODE_DIGITS_PER_GROUP: usize = 5;
const VERIFY_CODE_DIGITS: usize = VERIFY_CODE_GROUPS * VERIFY_CODE_DIGITS_PER_GROUP;
const VERIFY_CODE_MODULUS: u128 = 1_000_000_000_000_000_000_000_000_000_000;
const VERIFY_CODE_DOMAIN: &[u8] = b"fed-verify-v1";
const VERIFY_CODE_V2_DOMAIN: &[u8] = b"fed-verify-v2";

/// Bytes in a machine id: the daemon renders these 16 bytes as 32 lowercase
/// hex characters.
pub const MACHINE_ID_LEN: usize = 16;
const CLOUD_KEY_UPGRADE_HINT: &str =
    "start callosum with a module-secret-capable vault to import the legacy identity";

/// A peer's authoritative identity: its 32-byte X25519 static public key.
///
/// The bytes are private so that every key built from outside input passes
/// through [`PublicKey::from_hex`] or [`PublicKey::try_from_bytes`], which
/// refuse small-order points; read them back with [`PublicKey::as_bytes`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey([u8; KEY_LEN]);

impl PublicKey {
    /// Parse from the profile's 64-hex-char encoding.
    pub fn from_hex(hex_str: &str) -> Result<Self, IdentityError> {
        let bytes = hex::decode(hex_str).map_err(|_| IdentityError::BadKeyHex)?;
        let bytes: [u8; KEY_LEN] = bytes.try_into().map_err(|_| IdentityError::BadKeyLen)?;
        Self::try_from_bytes(bytes)
    }

    /// Wrap 32 raw bytes received from a peer, refusing a small-order point.
    ///
    /// Every place that turns untrusted bytes into a key (a Noise remote
    /// static, a QR payload, a relay token, a server's ephemeral key) goes
    /// through here, because nothing underneath repeats the check: `snow`
    /// computes a Diffie-Hellman against any 32 bytes and returns the all-zero
    /// result without complaint.
    pub fn try_from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self, IdentityError> {
        let key = Self(bytes);
        if key.is_small_order() {
            return Err(IdentityError::SmallOrderKey);
        }
        Ok(key)
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    /// The raw 32 key bytes.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Wrap 32 bytes without the small-order check, so tests can build the
    /// hostile keys that the checked constructors refuse.
    #[cfg(test)]
    pub(crate) fn from_bytes_unchecked(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// fed-wire §4: lowercase hex of the first 16 bytes of SHA-256(pubkey).
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.0);
        hex::encode(&digest[..16])
    }

    /// The `fed:<fingerprint>:<module>` namespace prefix for this peer.
    pub fn namespace_prefix(&self) -> String {
        format!("fed:{}:", self.fingerprint())
    }

    /// True for X25519 points of small order (identity/low-order subgroup),
    /// whose shared secret is all-zero with any peer key. fed-wire §13 requires
    /// rejecting these at profile load. `snow` performs no all-zero or
    /// small-order check of its own (its X25519 returns the all-zero secret as
    /// success), so this blocklist, applied by [`PublicKey::from_hex`] and
    /// [`PublicKey::try_from_bytes`], is the only layer.
    ///
    /// The blocklist is the canonical 7-point set (0, 1, the two order-8 points,
    /// p-1, p, p+1), each of the seven with bit 255 ignored (14 encodings).
    /// X25519 masks bit 255, so `b[31] |= 0x80` encodings alias the same points.
    fn is_small_order(&self) -> bool {
        // Canonical little-endian encodings of the low-order points.
        const SMALL_ORDER: [[u8; 32]; 7] = [
            // 0
            [0; 32],
            // 1
            {
                let mut b = [0u8; 32];
                b[0] = 1;
                b
            },
            // 325606250916557431795983626356110631294008115727848805560023387167927233504
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
            // 39382357235489614581723060781553021112529911719440698176882885853963445705823
            [
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
                0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
                0xd0, 0x9f, 0x11, 0x57,
            ],
            // p - 1
            {
                let mut b = [0xffu8; 32];
                b[0] = 0xec;
                b[31] = 0x7f;
                b
            },
            // p
            {
                let mut b = [0xffu8; 32];
                b[0] = 0xed;
                b[31] = 0x7f;
                b
            },
            // p + 1
            {
                let mut b = [0xffu8; 32];
                b[0] = 0xee;
                b[31] = 0x7f;
                b
            },
        ];
        let mut masked = self.0;
        // Compare with bit 255 cleared: X25519 ignores it, so 0x80-flipped
        // encodings alias the canonical points.
        masked[31] &= 0x7f;
        SMALL_ORDER.contains(&masked)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Full pubkeys are public material, but keep Debug short and greppable.
        write!(f, "PublicKey({}…)", &self.to_hex()[..8])
    }
}

/// Short manual verification code for a pair of pinned device static keys.
///
/// fed-wire r4.1 hashes `fed-verify-v1 || min(pubkey_a, pubkey_b) ||
/// max(pubkey_a, pubkey_b)`, then renders the first 20 digest bytes as a
/// zero-padded 30-digit decimal string in 6 groups of 5 digits. Sorting makes
/// both machines print the same code for the same pair.
pub fn verification_code(a: PublicKey, b: PublicKey) -> String {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };

    let mut hasher = Sha256::new();
    hasher.update(VERIFY_CODE_DOMAIN);
    hasher.update(first.0);
    hasher.update(second.0);
    render_verification_digest(&hasher.finalize())
}

/// Verification code for a pairing that may also bind both machines' ids.
///
/// When BOTH sides supply a machine id, the code is v2:
/// `SHA-256("fed-verify-v2" || min(key) || max(key) || id(min) || id(max))`,
/// where each id is the machine id's 16 raw bytes (its 32 hex characters
/// decoded) and travels with ITS key, so the ids are ordered by the keys, never
/// by their own value. Matching codes then mean the human compared key and id
/// together. The digest is rendered exactly like v1.
///
/// When EITHER id is absent the result is exactly [`verification_code`]: a
/// phone has no machine id, so its pairings and its code never change.
pub fn verification_code_with_machine_ids(
    a: PublicKey,
    a_machine_id: Option<[u8; MACHINE_ID_LEN]>,
    b: PublicKey,
    b_machine_id: Option<[u8; MACHINE_ID_LEN]>,
) -> String {
    let (Some(a_id), Some(b_id)) = (a_machine_id, b_machine_id) else {
        return verification_code(a, b);
    };
    let ((first, first_id), (second, second_id)) = if a <= b {
        ((a, a_id), (b, b_id))
    } else {
        ((b, b_id), (a, a_id))
    };

    let mut hasher = Sha256::new();
    hasher.update(VERIFY_CODE_V2_DOMAIN);
    hasher.update(first.0);
    hasher.update(second.0);
    hasher.update(first_id);
    hasher.update(second_id);
    render_verification_digest(&hasher.finalize())
}

/// Render the first 20 digest bytes as 30 zero-padded decimal digits in six
/// groups of five, the one rendering every verification code version shares.
fn render_verification_digest(digest: &[u8]) -> String {
    let value = digest[..20].iter().fold(0u128, |acc, byte| {
        ((acc << 8) + u128::from(*byte)) % VERIFY_CODE_MODULUS
    });
    let digits = format!("{value:0width$}", width = VERIFY_CODE_DIGITS);

    (0..VERIFY_CODE_GROUPS)
        .map(|i| {
            digits[i * VERIFY_CODE_DIGITS_PER_GROUP..(i + 1) * VERIFY_CODE_DIGITS_PER_GROUP]
                .to_string()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Ed25519 companion keypair used only for rdv-wire signatures and proofs.
///
/// Callers sign through [`CloudSigningKeypair::sign`] without copying the seed.
/// The companion is copied only as part of a device identity clone or to
/// complete a legacy identity with the companion already in the vault.
pub struct CloudSigningKeypair {
    signing: SigningKey,
}

impl CloudSigningKeypair {
    fn generate() -> Self {
        Self::from_seed(random())
    }

    fn from_seed(seed: [u8; ED25519_KEY_LEN]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    fn clone_for_device(&self) -> Self {
        Self {
            signing: self.signing.clone(),
        }
    }

    pub fn public_key_bytes(&self) -> [u8; ED25519_KEY_LEN] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }

    /// The private seed in hex, as the key file stores it. Public so tests can
    /// check that no log or error ever contains it.
    pub fn private_key_hex(&self) -> String {
        hex::encode(self.signing.as_bytes())
    }

    /// Sign `message` with Ed25519 (RFC 8032) and return the 64-byte signature.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

impl fmt::Debug for CloudSigningKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CloudSigningKeypair(pub {})", self.public_key_hex())
    }
}

/// X25519 keypair used exclusively to receive encrypted push notifications.
///
/// This is deliberately separate from the device transport key: a push sealing
/// participant can be exposed to HPKE operations that the Noise transport key's
/// security argument does not cover.
pub struct PushSealKeypair {
    private: Zeroizing<[u8; KEY_LEN]>,
    public: PublicKey,
}

impl PushSealKeypair {
    /// Private vault payload uses the existing key-file JSON format.
    pub fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(serde_json::to_vec(&self.key_file()).expect("key serialization"))
    }

    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        let parsed: PushSealKeyFile = serde_json::from_slice(bytes)
            .map_err(|_| IdentityError::KeyFileParse("invalid sealing key".into()))?;
        let decoded = parsed
            .private_key_hex
            .decode()
            .map_err(|_| IdentityError::BadKeyHex)?;
        let private = decoded
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::BadKeyLen)?;
        Ok(Self::from_private(Zeroizing::new(private)))
    }

    /// Generate a fresh push-notification sealing keypair.
    pub fn generate() -> Self {
        Self::from_private(Zeroizing::new(random()))
    }

    /// The public key sent to rendezvous during enrollment.
    pub fn public(&self) -> PublicKey {
        self.public
    }

    /// Load a push-notification sealing key from a 0600 private-key file.
    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        let raw = read_key_file(path)?;
        Self::from_secret_bytes(raw.as_bytes())
    }

    /// Persist this keypair's private half without overwriting an existing key.
    ///
    /// The temporary file is fully synced before exclusive publication, then the
    /// containing directory is synced so a power loss cannot report success while
    /// losing the newly named sealing key.
    pub fn save(&self, path: &Path) -> Result<(), IdentityError> {
        if path.exists() {
            return Err(IdentityError::KeyFileExists);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| IdentityError::KeyFileIo(e.to_string()))?;
        }
        atomic_write_key_file(path, &self.key_file(), true)
    }

    /// Persist this keypair's private half by atomically replacing an existing key.
    ///
    /// The temporary file is fully synced before the atomic rename, then the
    /// containing directory is synced so a power loss cannot report success while
    /// losing the newly named sealing key.
    pub fn replace(&self, path: &Path) -> Result<(), IdentityError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| IdentityError::KeyFileIo(e.to_string()))?;
        }
        atomic_write_key_file(path, &self.key_file(), false)
    }

    fn from_private(private: Zeroizing<[u8; KEY_LEN]>) -> Self {
        let public = PublicKey(MontgomeryPoint::mul_base_clamped(*private).to_bytes());
        Self { private, public }
    }

    fn key_file(&self) -> PushSealKeyFile {
        PushSealKeyFile {
            private_key_hex: hex::encode(self.private.as_ref()).into(),
        }
    }
}

impl fmt::Debug for PushSealKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PushSealKeypair(pub {})", self.public.fingerprint())
    }
}

/// This device's static keypair. The private key stays in this struct and the
/// vault; it is never logged, serialized into errors, or sent to a peer
/// (fed-wire I4). Noise uses the public key and DH operation instead.
pub struct DeviceKeypair {
    private: Zeroizing<[u8; KEY_LEN]>,
    public: PublicKey,
    cloud_signing: Option<CloudSigningKeypair>,
}

impl Clone for DeviceKeypair {
    fn clone(&self) -> Self {
        self.clone_keypair()
    }
}

impl DeviceKeypair {
    fn clone_keypair(&self) -> Self {
        Self {
            private: self.private.clone(),
            public: self.public,
            cloud_signing: self
                .cloud_signing
                .as_ref()
                .map(CloudSigningKeypair::clone_for_device),
        }
    }

    /// Generate a fresh identity for first-start vault provisioning.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut private = Zeroizing::new([0; KEY_LEN]);
        OsRng
            .try_fill_bytes(private.as_mut())
            .map_err(|_| IdentityError::Keygen)?;
        Ok(Self::from_private(
            private,
            Some(CloudSigningKeypair::generate()),
        ))
    }

    pub fn public(&self) -> PublicKey {
        self.public
    }

    pub fn has_cloud_signing_key(&self) -> bool {
        self.cloud_signing.is_some()
    }

    /// Vault format v1: byte 1, 32 X25519 private bytes, 32 Ed25519 seed bytes.
    /// No public halves are stored: they are derived from the private material.
    pub fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
        let signing = self.require_cloud_signing_key()?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(65));
        bytes.push(1);
        bytes.extend_from_slice(self.private.as_ref());
        bytes.extend_from_slice(signing.signing.as_bytes());
        Ok(bytes)
    }

    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != 65 || bytes[0] != 1 {
            return Err(IdentityError::KeyFileParse(
                "invalid identity vault format".into(),
            ));
        }
        let private: [u8; 32] = bytes[1..33].try_into().expect("checked length");
        Ok(Self::from_private(
            Zeroizing::new(private),
            Some(CloudSigningKeypair::from_seed(
                bytes[33..].try_into().expect("checked length"),
            )),
        ))
    }

    /// Complete a legacy import in memory. On restart, reuse the already stored
    /// companion rather than generating a different one for the same old file.
    pub fn complete_for_vault(&mut self, existing: Option<&Self>) -> Result<(), IdentityError> {
        if let Some(existing) = existing {
            if *self.private != *existing.private {
                return Err(IdentityError::KeyFileParse(
                    "identity differs from vault".into(),
                ));
            }
            if self.cloud_signing.is_none() {
                self.cloud_signing = Some(existing.require_cloud_signing_key()?.clone_for_device());
            }
        } else if self.cloud_signing.is_none() {
            self.cloud_signing = Some(CloudSigningKeypair::generate());
        }
        Ok(())
    }

    pub fn cloud_signing_public_hex(&self) -> Option<String> {
        self.cloud_signing
            .as_ref()
            .map(CloudSigningKeypair::public_key_hex)
    }

    /// Return the rdv-wire signing key when the device key file includes it.
    /// Older key files can still load for fingerprinting, verification-code, and
    /// Noise setup, but cloud enrollment and cloud-authenticated WebSocket flows
    /// must stop here with an upgrade hint instead of guessing past the missing
    /// signing material.
    pub fn require_cloud_signing_key(&self) -> Result<&CloudSigningKeypair, IdentityError> {
        self.cloud_signing
            .as_ref()
            .ok_or(IdentityError::CloudSigningKeyMissing)
    }

    fn from_private(
        private: Zeroizing<[u8; KEY_LEN]>,
        cloud_signing: Option<CloudSigningKeypair>,
    ) -> Self {
        let public = PublicKey(MontgomeryPoint::mul_base_clamped(*private).to_bytes());
        Self {
            private,
            public,
            cloud_signing,
        }
    }

    fn derive_shared_secret(&self, peer: PublicKey) -> Result<SharedSecret, ProviderError> {
        let shared = SharedSecret::from_bytes(
            MontgomeryPoint(*peer.as_bytes())
                .mul_clamped(*self.private)
                .to_bytes(),
        );
        reject_zero_secret(shared.as_bytes())?;
        Ok(shared)
    }

    #[cfg(test)]
    pub(crate) fn legacy_for_test(private: [u8; KEY_LEN]) -> Self {
        Self::from_private(Zeroizing::new(private), None)
    }

    /// Raw key access for interoperability tests against the default resolver.
    #[cfg(test)]
    pub(crate) fn private_bytes(&self) -> &[u8; KEY_LEN] {
        &self.private
    }

    /// Load from the key file: JSON `{private_key_hex, public_key_hex,
    /// ed25519_private_hex?}`, refused unless permissions are exactly 0600
    /// (fed-wire §13).
    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        let raw = read_key_file(path)?;
        Self::from_key_file(&KeyFile::parse(&raw)?)
    }

    /// Write the key file with 0600 permissions, refusing to overwrite.
    ///
    /// The key is written and synced under a temporary name, then published
    /// at `path` with a hard link that fails if `path` already exists, so the
    /// final name only ever holds a complete key: a crash or failed write
    /// mid-way leaves no file there for a later `load` to trip over. Publishing
    /// a name needs the parent-directory sync too: without it the key bytes are
    /// on disk but the entry naming them may not be, and a power cut leaves a
    /// device whose key file does not exist despite a successful `keygen`. The
    /// recovery path for a device key is re-enrolment, so on Unix the entry is
    /// synced where the filesystem supports it; see [`sync_parent_directory`]
    /// for the Windows gap.
    pub fn save(&self, path: &Path) -> Result<(), IdentityError> {
        if path.exists() {
            return Err(IdentityError::KeyFileExists);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| IdentityError::KeyFileIo(e.to_string()))?;
        }
        atomic_write_key_file(path, &self.key_file(), true)
    }

    /// Append the rdv-wire Ed25519 companion key to an existing device-key file
    /// without changing the X25519 identity. The rewrite is atomic on the target
    /// path so a crash cannot leave a half-written key file behind.
    ///
    /// Nothing locks the file between the read and the rename, so two upgrades
    /// of one file at once would each generate a different signing key and the
    /// later rename would silently replace the earlier one. The file is read
    /// back after the rename, and a run whose key is no longer there fails
    /// instead of returning a signing key that is not on disk. That narrows the
    /// race rather than closing it: a rename landing after the read-back still
    /// goes unseen.
    pub fn upgrade_with_signing_key(path: &Path) -> Result<Self, IdentityError> {
        let raw = read_key_file(path)?;
        let mut parsed = KeyFile::parse(&raw)?;
        let original = Self::from_key_file(&parsed)?;
        if parsed.ed25519_private_hex.is_some() {
            return Ok(original);
        }
        drop(original);
        parsed.ed25519_private_hex = Some(CloudSigningKeypair::generate().private_key_hex().into());
        let upgraded = Self::from_key_file(&parsed)?;
        atomic_write_key_file(path, &parsed, false)?;
        #[cfg(test)]
        KEY_UPGRADE_PUBLISHED_HOOK.with(|hook| {
            if let Some(after_publish) = hook.get() {
                after_publish(path);
            }
        });
        let on_disk = Self::load(path)?;
        if on_disk.public != upgraded.public
            || on_disk.cloud_signing_public_hex() != upgraded.cloud_signing_public_hex()
        {
            return Err(IdentityError::KeyFileIo(format!(
                "'{}' was rewritten by another key upgrade while this one ran; \
                 run the upgrade again to use the key that is now on disk",
                path.display()
            )));
        }
        Ok(upgraded)
    }

    fn from_key_file(parsed: &KeyFile) -> Result<Self, IdentityError> {
        let decoded = parsed
            .private_key_hex
            .decode()
            .map_err(|_| IdentityError::BadKeyHex)?;
        let private = decoded
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::BadKeyLen)?;
        let private = Zeroizing::new(private);
        let public = PublicKey::from_hex(&parsed.public_key_hex)?;
        if MontgomeryPoint::mul_base_clamped(*private).to_bytes() != public.0 {
            return Err(IdentityError::KeyFileParse(
                "public/private key mismatch".into(),
            ));
        }
        let cloud_signing = match &parsed.ed25519_private_hex {
            Some(seed_hex) => {
                let decoded = seed_hex
                    .decode()
                    .map_err(|_| IdentityError::BadSigningKeyHex)?;
                let seed: [u8; ED25519_KEY_LEN] = decoded
                    .as_slice()
                    .try_into()
                    .map_err(|_| IdentityError::BadSigningKeyLen)?;
                Some(CloudSigningKeypair::from_seed(seed))
            }
            None => None,
        };
        Ok(Self {
            private,
            public,
            cloud_signing,
        })
    }

    fn key_file(&self) -> KeyFile {
        KeyFile {
            private_key_hex: hex::encode(self.private.as_ref()).into(),
            public_key_hex: self.public.to_hex(),
            ed25519_private_hex: self
                .cloud_signing
                .as_ref()
                .map(|key| key.private_key_hex().into()),
        }
    }
}

impl IdentityProvider for DeviceKeypair {
    fn public_key(&self) -> PublicKey {
        self.public()
    }

    fn dh(&self, peer_public: PublicKey) -> Result<SharedSecret, ProviderError> {
        self.derive_shared_secret(peer_public)
    }
}

impl CloudSigner for DeviceKeypair {
    fn public_key(&self) -> Result<Ed25519Public, ProviderError> {
        self.require_cloud_signing_key()
            .map(CloudSigningKeypair::public_key_bytes)
            .map_err(|_| ProviderError::MissingSigner)
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, ProviderError> {
        self.require_cloud_signing_key()
            .map(|key| key.sign(message))
            .map_err(|_| ProviderError::MissingSigner)
    }
}

impl fmt::Debug for DeviceKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never expose the private key through Debug formatting.
        write!(f, "DeviceKeypair(pub {})", self.public.fingerprint())
    }
}

/// Keep the same JSON string representation while wiping owned private hex.
#[derive(Clone, serde::Deserialize)]
#[serde(from = "String")]
struct PrivateKeyHex(Zeroizing<String>);

impl PrivateKeyHex {
    fn decode(&self) -> Result<Zeroizing<Vec<u8>>, hex::FromHexError> {
        hex::decode(self.0.as_str()).map(Zeroizing::new)
    }
}

impl From<String> for PrivateKeyHex {
    fn from(hex: String) -> Self {
        Self(Zeroizing::new(hex))
    }
}

impl serde::Serialize for PrivateKeyHex {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct KeyFile {
    private_key_hex: PrivateKeyHex,
    public_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ed25519_private_hex: Option<PrivateKeyHex>,
}

impl KeyFile {
    fn parse(raw: &str) -> Result<Self, IdentityError> {
        // Serde's type errors can echo strings from the private-key file.
        serde_json::from_str(raw)
            .map_err(|_| IdentityError::KeyFileParse("invalid device key".into()))
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PushSealKeyFile {
    private_key_hex: PrivateKeyHex,
}

/// Read a private-key file. On Unix it is refused unless it is a regular file
/// with mode exactly 0600 (fed-wire §13); on Windows the owner-only ACL from
/// `protect_key_file` is applied before the read instead.
///
/// On Unix the checks and the read use one open handle. Checking the path and then
/// opening it again would let the file be swapped between the two steps, and
/// `fs::metadata` follows symlinks, so a link to some other 0600 file would
/// pass the mode check on the link's target. On Unix a symlink in the final
/// path component is therefore refused, as `O_NOFOLLOW` would refuse it (std
/// has no portable spelling of that flag and this crate forbids unsafe code):
/// the path itself is examined with `symlink_metadata`, and the opened handle
/// must then be the same device and inode, so a file or link substituted
/// between the two calls that leads to a different file is refused as well.
/// (A link swapped in that points back at the very same inode is not caught,
/// and reads the same bytes the check approved.)
fn read_key_file(path: &Path) -> Result<Zeroizing<String>, IdentityError> {
    let io_error = |e: io::Error| IdentityError::KeyFileIo(e.to_string());
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let not_regular = || {
            IdentityError::KeyFileIo(format!(
                "'{}' must be a regular file, not a symlink or other special file",
                path.display()
            ))
        };
        let entry = fs::symlink_metadata(path).map_err(io_error)?;
        if !entry.file_type().is_file() {
            return Err(not_regular());
        }
        let file = fs::File::open(path).map_err(io_error)?;
        let opened = file.metadata().map_err(io_error)?;
        if !opened.is_file() || (opened.dev(), opened.ino()) != (entry.dev(), entry.ino()) {
            return Err(not_regular());
        }
        let mode = opened.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(IdentityError::KeyFilePermissions { mode });
        }
        file
    };
    protect_key_file(path)?;
    #[cfg(not(unix))]
    let mut file = fs::File::open(path).map_err(io_error)?;
    let mut raw = Zeroizing::new(String::new());
    io::Read::read_to_string(&mut file, &mut raw).map_err(io_error)?;
    Ok(raw)
}

// Restrict Windows ACLs before writing or reading secret bytes. Unix keeps its
// existing 0600 create mode and strict load refusal; it must not repair a load
// that would previously have been refused.
fn protect_key_file(path: &Path) -> Result<(), IdentityError> {
    #[cfg(test)]
    KEY_PROTECTION_HOOK.with(|hook| {
        if let Some(protect) = hook.get() {
            protect(path)?;
        }
        Ok(())
    })?;
    #[cfg(windows)]
    cortexkit_lease::protect_file(path).map_err(|e| IdentityError::KeyFileIo(e.to_string()))?;
    #[cfg(not(windows))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
fn write_new_key_file<T: serde::Serialize>(path: &Path, key_file: &T) -> Result<(), IdentityError> {
    let contents = serde_json::to_string_pretty(key_file).expect("key file struct serializes");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| IdentityError::KeyFileIo(e.to_string()))?;
    // This call created the file, so a failure from here on tries to remove it
    // again: an empty or half-written key file should not be left behind,
    // whether it sits at a final name or at a temporary one nobody would clean
    // up. Removal is best effort; its own error would hide the real one.
    let written = protect_key_file(path).and_then(|()| {
        file.write_all(contents.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| IdentityError::KeyFileIo(e.to_string()))
    });
    if written.is_err() {
        drop(file);
        let _ = fs::remove_file(path);
    }
    written
}

/// Sync the parent directory on Unix; Windows has an interim no-op policy.
///
/// On Unix the parent is opened read-only because directory handles are syncable that
/// way. Opening a directory for writing returns `IsADirectory` on Unix; that
/// error is intentionally not tolerated. Widening the tolerated error set
/// until a write-mode open stops failing would make this helper return `Ok`
/// without syncing anything, leaving every caller with a false durability
/// signal.
///
/// Some filesystems do not support syncing directory handles and report
/// `Unsupported` or `InvalidInput`. The file bytes were already synced before
/// the rename, so ignoring only those errors reduces durability but does not
/// compromise file integrity. Every other error, including genuine I/O
/// failures, is returned to the caller.
///
/// Windows cannot use the plain read-only directory open below, and this crate
/// forbids unsafe native handle code. Callers still sync the file's bytes before
/// publication; NTFS rename is atomic, so replacement does not expose torn file
/// contents. A freshly created file's directory entry may nevertheless be lost
/// in a power cut immediately after creation. A shared helper planned in the
/// cortexkit commons crates is meant to replace files durably on every
/// platform, directory entry included, using safe native calls instead of
/// suppressing open errors. Until then, this gap also affects the other
/// rename-based writers: credential replacement and the roster-retirement
/// journal.
pub fn sync_parent_directory(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows_sync_parent_directory(path)
    }
    #[cfg(not(windows))]
    {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let result = fs::File::open(parent).and_then(|directory| directory.sync_all());
        finish_directory_sync(result)
    }
}

// Also compiled into Unix test builds, so the unit test below can pin the no-op
// on a machine that never runs Windows. Windows production calls this function.
#[cfg(any(windows, test))]
fn windows_sync_parent_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(not(windows))]
fn finish_directory_sync(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::Unsupported | ErrorKind::InvalidInput
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

fn atomic_write_key_file<T: serde::Serialize>(
    path: &Path,
    key_file: &T,
    no_replace: bool,
) -> Result<(), IdentityError> {
    use crate::atomic_file::{AtomicFile, FileMode};

    let io_error = |error: io::Error| {
        if no_replace
            && (error.kind() == ErrorKind::AlreadyExists
                || (error.kind() == ErrorKind::InvalidInput
                    && fs::symlink_metadata(path)
                        .is_ok_and(|metadata| metadata.file_type().is_symlink())))
        {
            IdentityError::KeyFileExists
        } else {
            IdentityError::KeyFileIo(error.to_string())
        }
    };
    let mut staged = AtomicFile::new(path, FileMode::OwnerOnly).map_err(io_error)?;
    protect_key_file(staged.temporary_path())?;
    let contents =
        Zeroizing::new(serde_json::to_string_pretty(key_file).expect("key file struct serializes"));
    staged.write_all(contents.as_bytes()).map_err(io_error)?;
    #[cfg(test)]
    KEY_PUBLICATION_BARRIER.with(|hook| {
        if let Some(barrier) = hook.borrow().as_ref() {
            barrier.wait();
        }
    });
    staged.publish(no_replace).map_err(io_error)
}

#[cfg(test)]
type KeyProtectionHook = fn(&Path) -> Result<(), IdentityError>;

#[cfg(test)]
thread_local! {
    static KEY_PUBLICATION_BARRIER: std::cell::RefCell<Option<std::sync::Arc<std::sync::Barrier>>> = const { std::cell::RefCell::new(None) };
    static KEY_PROTECTION_HOOK: std::cell::Cell<Option<KeyProtectionHook>> = const { std::cell::Cell::new(None) };
    /// Runs in [`DeviceKeypair::upgrade_with_signing_key`] right after its
    /// rename, so a test can stand in for a second upgrade that wins the race.
    static KEY_UPGRADE_PUBLISHED_HOOK: std::cell::Cell<Option<fn(&Path)>> = const { std::cell::Cell::new(None) };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    BadKeyHex,
    BadKeyLen,
    BadSigningKeyHex,
    BadSigningKeyLen,
    SmallOrderKey,
    Keygen,
    KeyFileExists,
    KeyFilePermissions { mode: u32 },
    KeyFileIo(String),
    KeyFileParse(String),
    CloudSigningKeyMissing,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadKeyHex => write!(f, "key is not valid hex"),
            Self::BadKeyLen => write!(f, "key must be exactly 32 bytes (64 hex chars)"),
            Self::BadSigningKeyHex => write!(f, "Ed25519 signing key is not valid hex"),
            Self::BadSigningKeyLen => write!(
                f,
                "Ed25519 signing key must be exactly 32 bytes (64 hex chars)"
            ),
            Self::SmallOrderKey => write!(
                f,
                "key is a small-order X25519 point and can never be a legitimate peer key"
            ),
            Self::Keygen => write!(f, "keypair generation failed"),
            Self::KeyFileExists => write!(f, "key file already exists; refusing to overwrite"),
            Self::KeyFilePermissions { mode } => write!(
                f,
                "key file permissions are {mode:o}; must be exactly 600 — run: chmod 600 <key file>"
            ),
            Self::KeyFileIo(e) => write!(f, "key file io: {e}"),
            Self::KeyFileParse(e) => write!(f, "key file parse: {e}"),
            Self::CloudSigningKeyMissing => write!(
                f,
                "cloud rendezvous requires the Ed25519 companion key; run: {CLOUD_KEY_UPGRADE_HINT}"
            ),
        }
    }
}

impl Error for IdentityError {}

#[cfg(test)]
pub(crate) mod key_hygiene_tests;

#[cfg(test)]
mod upgrade_race_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// fed-wire §4 test vector.
    #[test]
    fn fingerprint_matches_spec_test_vector() {
        let pk_bytes: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
        let pk = PublicKey(pk_bytes);
        assert_eq!(
            pk.to_hex(),
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        );
        assert_eq!(pk.fingerprint(), "ae216c2ef5247a3782c135efa279a3e4");
        assert_eq!(
            pk.namespace_prefix(),
            "fed:ae216c2ef5247a3782c135efa279a3e4:"
        );
    }

    #[test]
    fn from_hex_rejects_malformed_keys() {
        assert_eq!(
            PublicKey::from_hex("zz"),
            Err(IdentityError::BadKeyHex),
            "non-hex"
        );
        assert_eq!(
            PublicKey::from_hex("0102"),
            Err(IdentityError::BadKeyLen),
            "short"
        );
        let long = "01".repeat(33);
        assert_eq!(
            PublicKey::from_hex(&long),
            Err(IdentityError::BadKeyLen),
            "long"
        );
    }

    #[test]
    fn from_hex_rejects_small_order_points() {
        // Zero point, identity point, and the high-bit alias of the zero point:
        // all-zero shared secrets waiting to happen.
        let zero = "00".repeat(32);
        assert_eq!(
            PublicKey::from_hex(&zero),
            Err(IdentityError::SmallOrderKey)
        );

        let mut one = vec![0u8; 32];
        one[0] = 1;
        assert_eq!(
            PublicKey::from_hex(&hex::encode(&one)),
            Err(IdentityError::SmallOrderKey)
        );

        // p - 1 with bit 255 set (masked alias).
        let mut pm1_alias = vec![0xffu8; 32];
        pm1_alias[0] = 0xec;
        assert_eq!(
            PublicKey::from_hex(&hex::encode(&pm1_alias)),
            Err(IdentityError::SmallOrderKey)
        );
    }

    #[test]
    fn verification_code_is_order_independent() {
        let a = PublicKey(core::array::from_fn(|i| (i + 1) as u8));
        let b = PublicKey(core::array::from_fn(|i| 0x80u8.wrapping_add(i as u8)));
        assert_eq!(verification_code(a, b), verification_code(b, a));
    }

    const VERIFICATION_CODE_VECTORS: &str = "../../test-vectors/fed-wire/verification-code.jsonl";

    /// One vector's name, then each side's key and optional machine id.
    type VectorInput = (
        &'static str,
        PublicKey,
        Option<[u8; MACHINE_ID_LEN]>,
        PublicKey,
        Option<[u8; MACHINE_ID_LEN]>,
    );

    /// The inputs of every committed verification-code vector, by name.
    /// The local `key_a` sorts below `key_b`, so each `sides_swapped` case
    /// passes the higher key as the first argument.
    fn verification_code_vector_inputs() -> Vec<VectorInput> {
        let key_a = PublicKey(core::array::from_fn(|i| (i + 1) as u8));
        let key_b = PublicKey(core::array::from_fn(|i| 0x80u8.wrapping_add(i as u8)));
        // id_low sorts below id_high; binding id_high to the LOWER key makes
        // key order and id order disagree, which is what pins "ids follow keys".
        let id_low: [u8; MACHINE_ID_LEN] = core::array::from_fn(|i| 0x10 + i as u8);
        let id_high: [u8; MACHINE_ID_LEN] = core::array::from_fn(|i| 0xe0 + i as u8);
        vec![
            ("v1_both_ids_absent", key_a, None, key_b, None),
            ("v1_lower_key_id_absent", key_a, None, key_b, Some(id_low)),
            ("v1_higher_key_id_absent", key_a, Some(id_low), key_b, None),
            (
                "v2_both_ids_present",
                key_a,
                Some(id_low),
                key_b,
                Some(id_high),
            ),
            (
                "v2_both_ids_present_sides_swapped",
                key_b,
                Some(id_high),
                key_a,
                Some(id_low),
            ),
            (
                "v2_ids_ordered_against_keys",
                key_a,
                Some(id_high),
                key_b,
                Some(id_low),
            ),
            (
                "v2_ids_ordered_against_keys_sides_swapped",
                key_b,
                Some(id_low),
                key_a,
                Some(id_high),
            ),
        ]
    }

    fn vector_row(
        name: &str,
        key_a: PublicKey,
        id_a: Option<[u8; MACHINE_ID_LEN]>,
        key_b: PublicKey,
        id_b: Option<[u8; MACHINE_ID_LEN]>,
    ) -> serde_json::Value {
        let formula = if id_a.is_some() && id_b.is_some() {
            "v2"
        } else {
            "v1"
        };
        serde_json::json!({
            "name": name,
            "key_a": key_a.to_hex(),
            "machine_id_a": id_a.map(hex::encode),
            "key_b": key_b.to_hex(),
            "machine_id_b": id_b.map(hex::encode),
            "formula": formula,
            "code": verification_code_with_machine_ids(key_a, id_a, key_b, id_b),
        })
    }

    fn committed_verification_code_vectors() -> Vec<serde_json::Value> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VERIFICATION_CODE_VECTORS);
        let raw = fs::read_to_string(&path).expect("verification-code vectors are readable");
        raw.lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with("//"))
            .map(|line| serde_json::from_str(line).expect("vector row is JSON"))
            .collect()
    }

    fn committed_code(rows: &[serde_json::Value], name: &str) -> String {
        rows.iter()
            .find(|row| row["name"] == name)
            .unwrap_or_else(|| panic!("vector {name} is missing"))["code"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn verification_code_vectors_match_the_production_function() {
        let rows = committed_verification_code_vectors();
        let inputs = verification_code_vector_inputs();
        // Pinned so a truncated file fails loudly instead of testing less.
        assert_eq!(rows.len(), 7);
        assert_eq!(rows.len(), inputs.len());
        for (row, (name, key_a, id_a, key_b, id_b)) in rows.iter().zip(inputs) {
            assert_eq!(
                row,
                &vector_row(name, key_a, id_a, key_b, id_b),
                "vector {name}"
            );
            let decode_id = |field: &str| {
                row[field].as_str().map(|value| {
                    <[u8; MACHINE_ID_LEN]>::try_from(hex::decode(value).unwrap()).unwrap()
                })
            };
            // Rebuild from the committed text, so an edited row fails too.
            let key = |field: &str| PublicKey::from_hex(row[field].as_str().unwrap()).unwrap();
            assert_eq!(
                verification_code_with_machine_ids(
                    key("key_a"),
                    decode_id("machine_id_a"),
                    key("key_b"),
                    decode_id("machine_id_b"),
                ),
                row["code"].as_str().unwrap(),
                "vector {name}"
            );
            if row["formula"] == "v1" {
                assert_eq!(
                    row["code"].as_str().unwrap(),
                    verification_code(key("key_a"), key("key_b")),
                    "a v1 vector is exactly the v1 code: {name}"
                );
            } else {
                assert_ne!(
                    row["code"].as_str().unwrap(),
                    verification_code(key("key_a"), key("key_b")),
                    "a v2 vector covers the ids: {name}"
                );
            }
        }
    }

    #[test]
    fn verification_code_v2_is_order_independent_and_follows_key_order() {
        let rows = committed_verification_code_vectors();
        assert_eq!(
            committed_code(&rows, "v2_both_ids_present"),
            committed_code(&rows, "v2_both_ids_present_sides_swapped")
        );
        assert_eq!(
            committed_code(&rows, "v2_ids_ordered_against_keys"),
            committed_code(&rows, "v2_ids_ordered_against_keys_sides_swapped")
        );
        // The same two ids bound to the opposite keys is a different pairing,
        // so it must give a different code: the ids are not sorted on their own.
        assert_ne!(
            committed_code(&rows, "v2_both_ids_present"),
            committed_code(&rows, "v2_ids_ordered_against_keys")
        );
        let v1 = committed_code(&rows, "v1_both_ids_absent");
        assert_eq!(committed_code(&rows, "v1_lower_key_id_absent"), v1);
        assert_eq!(committed_code(&rows, "v1_higher_key_id_absent"), v1);
    }

    struct ProtectionHookReset;

    impl Drop for ProtectionHookReset {
        fn drop(&mut self) {
            KEY_PROTECTION_HOOK.with(|hook| hook.set(None));
        }
    }

    #[test]
    fn key_file_writes_require_owner_protection_before_secret_bytes() {
        let dir = unique_test_dir("protection-write");
        fs::create_dir_all(&dir).unwrap();
        let device = DeviceKeypair::generate().unwrap();
        let push = PushSealKeypair::generate();
        let push_path = dir.join("push.key");
        push.save(&push_path).unwrap();
        let legacy_path = dir.join("legacy.key");
        write_new_key_file(
            &legacy_path,
            &KeyFile {
                private_key_hex: hex::encode(device.private_bytes()).into(),
                public_key_hex: device.public().to_hex(),
                ed25519_private_hex: None,
            },
        )
        .unwrap();
        let push_before = fs::read(&push_path).unwrap();
        let legacy_before = fs::read(&legacy_path).unwrap();
        let denial = IdentityError::KeyFileIo("owner protection denied".into());
        KEY_PROTECTION_HOOK.with(|hook| {
            hook.set(Some(|path| {
                if fs::metadata(path).unwrap().len() == 0 {
                    Err(IdentityError::KeyFileIo("owner protection denied".into()))
                } else {
                    Ok(())
                }
            }))
        });
        let _reset = ProtectionHookReset;
        assert_eq!(
            device.save(&dir.join("new-device.key")),
            Err(denial.clone()),
            "device creation must propagate protection denial before writing"
        );
        assert_eq!(
            push.save(&dir.join("new-push.key")),
            Err(denial.clone()),
            "push-seal creation must propagate protection denial before writing"
        );
        assert_eq!(
            PushSealKeypair::generate().replace(&push_path),
            Err(denial.clone()),
            "push-seal replacement must protect its temporary file before writing"
        );
        assert!(
            matches!(DeviceKeypair::upgrade_with_signing_key(&legacy_path), Err(error) if error == denial),
            "device upgrade must protect its temporary file before writing"
        );
        assert!(
            !dir.join("new-device.key").exists(),
            "failed device creation must leave no key file at the final name"
        );
        assert!(!dir.join("new-push.key").exists());
        assert_eq!(fs::read(&push_path).unwrap(), push_before);
        assert_eq!(fs::read(&legacy_path).unwrap(), legacy_before);
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name().to_string_lossy().starts_with('.') {
                assert_eq!(
                    entry.metadata().unwrap().len(),
                    0,
                    "protection denial must leave no secret bytes in temporary files"
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn key_file_loads_require_owner_protection_before_deserialization() {
        let dir = unique_test_dir("protection-load");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("invalid.key");
        write_new_key_file(&path, &"not a key file").unwrap();
        KEY_PROTECTION_HOOK.with(|hook| {
            hook.set(Some(|_| {
                Err(IdentityError::KeyFileIo("owner protection denied".into()))
            }))
        });
        let _reset = ProtectionHookReset;
        assert!(
            matches!(DeviceKeypair::load(&path), Err(IdentityError::KeyFileIo(message)) if message == "owner protection denied"),
            "device load must fail on protection denial before parsing invalid bytes"
        );
        assert!(
            matches!(PushSealKeypair::load(&path), Err(IdentityError::KeyFileIo(message)) if message == "owner protection denied"),
            "push-seal load must fail on protection denial before parsing invalid bytes"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn malformed_key_file_errors_do_not_echo_private_text() {
        let dir = unique_test_dir("redacted-key-file");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("invalid.key");
        let private_text = "a7".repeat(KEY_LEN);
        write_new_key_file(&path, &private_text).unwrap();
        let errors = [
            ("device load", DeviceKeypair::load(&path).unwrap_err()),
            ("push seal load", PushSealKeypair::load(&path).unwrap_err()),
            (
                "device upgrade",
                DeviceKeypair::upgrade_with_signing_key(&path).unwrap_err(),
            ),
        ];
        fs::remove_dir_all(dir).unwrap();

        let leaked_by: Vec<_> = errors
            .into_iter()
            .filter_map(|(operation, error)| {
                assert!(
                    matches!(error, IdentityError::KeyFileParse(_)),
                    "{operation}"
                );
                (error.to_string().contains(&private_text)
                    || format!("{error:?}").contains(&private_text))
                .then_some(operation)
            })
            .collect();
        assert!(leaked_by.is_empty(), "private text echoed by {leaked_by:?}");
    }

    #[test]
    fn generated_keypair_round_trips_through_key_file() {
        let dir = std::env::temp_dir().join(format!("fed-test-{}", std::process::id()));
        let path = dir.join("device.key");
        let kp = DeviceKeypair::generate().expect("keygen");
        kp.save(&path).expect("save");

        // Refuses overwrite.
        assert_eq!(kp.save(&path), Err(IdentityError::KeyFileExists));

        let loaded = DeviceKeypair::load(&path).expect("load");
        assert_eq!(loaded.public(), kp.public());
        assert_eq!(loaded.private_bytes(), kp.private_bytes());
        assert_eq!(
            loaded.cloud_signing_public_hex(),
            kp.cloud_signing_public_hex()
        );
        assert!(loaded.has_cloud_signing_key());

        // Refuses loose permissions.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                DeviceKeypair::load(&path),
                Err(IdentityError::KeyFilePermissions { mode: 0o644 })
            ));
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn push_seal_keypair_generates_distinct_x25519_public_keys() {
        let first = PushSealKeypair::generate();
        let second = PushSealKeypair::generate();

        assert_eq!(first.public().to_hex().len(), KEY_LEN * 2);
        assert!(PublicKey::from_hex(&first.public().to_hex()).is_ok());
        assert_ne!(first.public(), second.public());
    }

    #[test]
    fn push_seal_keypair_round_trips_private_key_file_with_mode_0600() {
        let dir = unique_test_dir("push-seal-key");
        let path = dir.join("device.push-seal.key");
        let keypair = PushSealKeypair::generate();
        keypair.save(&path).expect("save push sealing key");

        let loaded = PushSealKeypair::load(&path).expect("load push sealing key");
        assert!(*loaded.private == *keypair.private);
        assert_eq!(loaded.public(), keypair.public());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn legacy_phase_two_key_file_loads_but_cloud_paths_fail_with_upgrade_hint() {
        let dir = std::env::temp_dir().join(format!("fed-legacy-{}", std::process::id()));
        let path = dir.join("device.key");
        let kp = DeviceKeypair::generate().expect("keygen");
        let legacy = KeyFile {
            private_key_hex: hex::encode(kp.private_bytes()).into(),
            public_key_hex: kp.public().to_hex(),
            ed25519_private_hex: None,
        };
        fs::create_dir_all(&dir).unwrap();
        write_new_key_file(&path, &legacy).unwrap();

        let loaded = DeviceKeypair::load(&path).expect("legacy file still loads");
        assert_eq!(loaded.public(), kp.public());
        assert!(!loaded.has_cloud_signing_key());
        let err = loaded.require_cloud_signing_key().unwrap_err();
        assert_eq!(err, IdentityError::CloudSigningKeyMissing);
        assert!(err.to_string().contains(CLOUD_KEY_UPGRADE_HINT));

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn upgrade_with_signing_key_is_atomic_and_keeps_x25519_identity() {
        let dir = std::env::temp_dir().join(format!("fed-upgrade-{}", std::process::id()));
        let path = dir.join("device.key");
        let kp = DeviceKeypair::generate().expect("keygen");
        let legacy = KeyFile {
            private_key_hex: hex::encode(kp.private_bytes()).into(),
            public_key_hex: kp.public().to_hex(),
            ed25519_private_hex: None,
        };
        fs::create_dir_all(&dir).unwrap();
        write_new_key_file(&path, &legacy).unwrap();

        let upgraded = DeviceKeypair::upgrade_with_signing_key(&path).expect("upgrade");
        assert_eq!(upgraded.public(), kp.public());
        assert_eq!(upgraded.private_bytes(), kp.private_bytes());
        assert!(upgraded.has_cloud_signing_key());
        let cloud_pub = upgraded.cloud_signing_public_hex().expect("signing key");

        let reloaded = DeviceKeypair::load(&path).expect("reload upgraded file");
        assert_eq!(reloaded.public(), kp.public());
        assert_eq!(reloaded.private_bytes(), kp.private_bytes());
        assert_eq!(reloaded.cloud_signing_public_hex(), Some(cloud_pub.clone()));

        let upgraded_again =
            DeviceKeypair::upgrade_with_signing_key(&path).expect("idempotent upgrade");
        assert_eq!(upgraded_again.cloud_signing_public_hex(), Some(cloud_pub));

        fs::remove_dir_all(&dir).ok();
    }

    fn unique_test_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "fed-identity-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn device_key_load_and_upgrade_reject_mismatched_public_half() {
        let dir = unique_test_dir("mismatched-device");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("device.json");
        let a = DeviceKeypair::generate().unwrap();
        a.save(&path).unwrap();
        assert_eq!(DeviceKeypair::load(&path).unwrap().public(), a.public());
        let mut file = a.key_file();
        file.public_key_hex = DeviceKeypair::generate().unwrap().public().to_hex();
        for signing in [file.ed25519_private_hex.clone(), None] {
            file.ed25519_private_hex = signing;
            let bytes = serde_json::to_vec(&file).unwrap();
            fs::write(&path, &bytes).unwrap();
            assert!(
                DeviceKeypair::load(&path).is_err(),
                "mismatched public half loaded"
            );
            assert!(
                DeviceKeypair::upgrade_with_signing_key(&path).is_err(),
                "mismatched public half upgraded"
            );
            assert_eq!(
                fs::read(&path).unwrap(),
                bytes,
                "refused identity must not be rewritten"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn push_seal_save_concurrent_publication_never_overwrites() {
        let dir = unique_test_dir("concurrent-seal");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("seal.json");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let writers: Vec<_> = (0..2)
            .map(|_| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    KEY_PUBLICATION_BARRIER.with(|hook| *hook.borrow_mut() = Some(barrier));
                    let key = PushSealKeypair::generate();
                    (key.public(), key.save(&path))
                })
            })
            .collect();
        let results: Vec<_> = writers.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(
            results.iter().filter(|(_, r)| r.is_ok()).count(),
            1,
            "exactly one key must win publication"
        );
        assert_eq!(
            results
                .iter()
                .filter(|(_, r)| *r == Err(IdentityError::KeyFileExists))
                .count(),
            1
        );
        assert_eq!(
            PushSealKeypair::load(&path).unwrap().public(),
            results.iter().find(|(_, r)| r.is_ok()).unwrap().0
        );
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            1,
            "temporary keys must be removed"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    // Unix only: on Windows the parent-directory sync is a deliberate no-op
    // (see sync_parent_directory), so there is no directory handle to check.
    #[cfg(unix)]
    #[test]
    fn sync_parent_directory_uses_read_only_syncable_handle() {
        let dir = unique_test_dir("directory-sync");
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("replacement.json");
        fs::write(&target, b"already synced file bytes").unwrap();

        sync_parent_directory(&target).expect("read-only directory handle is syncable");

        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sync_parent_directory_does_not_tolerate_is_a_directory() {
        let dir = unique_test_dir("is-a-directory");
        fs::create_dir_all(&dir).unwrap();
        let error = fs::OpenOptions::new()
            .write(true)
            .open(&dir)
            .expect_err("write-mode directory open must fail");
        assert_eq!(error.kind(), ErrorKind::IsADirectory);

        let error = finish_directory_sync(Err(error)).expect_err("EISDIR must propagate");
        assert_eq!(error.kind(), ErrorKind::IsADirectory);

        fs::remove_dir_all(dir).unwrap();
    }

    // Missing-parent errors belong to the Unix directory-open contract. The
    // Windows no-op deliberately does not inspect the parent at all.
    #[cfg(unix)]
    #[test]
    fn sync_parent_directory_propagates_missing_parent() {
        let dir = unique_test_dir("missing-parent");
        let target = dir.join("replacement.json");

        let error = sync_parent_directory(&target).expect_err("missing parent must fail");
        assert_eq!(error.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn windows_directory_sync_returns_ok_without_opening_parent() {
        let dir = unique_test_dir("windows-no-directory-sync");
        assert!(!dir.exists(), "the parent must not exist for this control");
        let target = dir.join("replacement.json");
        assert!(
            windows_sync_parent_directory(&target).is_ok(),
            "Windows directory sync must return Ok without opening a missing parent"
        );
        #[cfg(windows)]
        assert!(
            sync_parent_directory(&target).is_ok(),
            "the public Windows helper must use the no-op policy"
        );
        assert!(!dir.exists(), "directory sync must not create the parent");
    }

    #[test]
    fn debug_never_contains_private_key() {
        let kp = DeviceKeypair::generate().expect("keygen");
        let private_hex = hex::encode(kp.private_bytes());
        let debug = format!("{kp:?}");
        assert!(!debug.contains(&private_hex));
        let cloud_debug = format!("{:?}", kp.require_cloud_signing_key().unwrap());
        assert!(!cloud_debug.contains(&kp.require_cloud_signing_key().unwrap().private_key_hex()));
    }
}
