//! Device identity: X25519 static keypairs and peer fingerprints (fed-wire §4).

use std::{error::Error, fmt, fs, io::Write, path::Path};

use sha2::{Digest, Sha256};

/// Bytes in an X25519 public or private key.
pub const KEY_LEN: usize = 32;

/// Hex chars in a fingerprint: first 16 bytes (128 bits) of SHA-256(pubkey).
pub const FINGERPRINT_HEX_LEN: usize = 32;

const VERIFY_CODE_GROUPS: usize = 6;
const VERIFY_CODE_DIGITS_PER_GROUP: usize = 5;
const VERIFY_CODE_DIGITS: usize = VERIFY_CODE_GROUPS * VERIFY_CODE_DIGITS_PER_GROUP;
const VERIFY_CODE_MODULUS: u128 = 1_000_000_000_000_000_000_000_000_000_000;
const VERIFY_CODE_DOMAIN: &[u8] = b"fed-verify-v1";

/// A peer's authoritative identity: its 32-byte X25519 static public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey(pub [u8; KEY_LEN]);

impl PublicKey {
    /// Parse from the profile's 64-hex-char encoding.
    pub fn from_hex(hex_str: &str) -> Result<Self, IdentityError> {
        let bytes = hex::decode(hex_str).map_err(|_| IdentityError::BadKeyHex)?;
        let bytes: [u8; KEY_LEN] = bytes.try_into().map_err(|_| IdentityError::BadKeyLen)?;
        let key = Self(bytes);
        if key.is_small_order() {
            return Err(IdentityError::SmallOrderKey);
        }
        Ok(key)
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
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
    /// rejecting these at profile load; `snow`'s runtime all-zero check is the
    /// second layer, this is the fail-loud config-time layer.
    ///
    /// The blocklist is the canonical 7-point set (0, 1, the two order-8 points,
    /// p-1, p, p+1) plus their three high-bit variants for the final trio —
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
    let digest = hasher.finalize();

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

/// This device's static keypair. The private key stays in this struct and the
/// key file; it is never logged, serialized into errors, or sent anywhere
/// (fed-wire I4) — Noise consumes it by reference at handshake build time.
pub struct DeviceKeypair {
    private: [u8; KEY_LEN],
    public: PublicKey,
}

impl DeviceKeypair {
    /// Generate a fresh keypair using snow's key generator (used by `fed-cli keygen` and the `fed-module init` compatibility alias).
    pub fn generate() -> Result<Self, IdentityError> {
        let keypair = snow::Builder::new(
            crate::transport::NOISE_PATTERN
                .parse()
                .expect("static Noise pattern string parses"),
        )
        .generate_keypair()
        .map_err(|_| IdentityError::Keygen)?;
        let private: [u8; KEY_LEN] = keypair
            .private
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::Keygen)?;
        let public: [u8; KEY_LEN] = keypair
            .public
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::Keygen)?;
        Ok(Self {
            private,
            public: PublicKey(public),
        })
    }

    pub fn public(&self) -> PublicKey {
        self.public
    }

    /// Private key bytes for the Noise builder. Crate-internal: only the
    /// transport layer may read the secret.
    pub(crate) fn private_bytes(&self) -> &[u8; KEY_LEN] {
        &self.private
    }

    /// Load from the key file: JSON `{private_key_hex, public_key_hex}`,
    /// refused unless permissions are exactly 0600 (fed-wire §13).
    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(path).map_err(|e| IdentityError::KeyFileIo(e.to_string()))?;
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o600 {
                return Err(IdentityError::KeyFilePermissions { mode });
            }
        }
        let raw = fs::read_to_string(path).map_err(|e| IdentityError::KeyFileIo(e.to_string()))?;
        let parsed: KeyFile =
            serde_json::from_str(&raw).map_err(|e| IdentityError::KeyFileParse(e.to_string()))?;
        let private = hex::decode(&parsed.private_key_hex)
            .map_err(|_| IdentityError::BadKeyHex)?
            .try_into()
            .map_err(|_| IdentityError::BadKeyLen)?;
        let public = PublicKey::from_hex(&parsed.public_key_hex)?;
        Ok(Self { private, public })
    }

    /// Write the key file with 0600 permissions, refusing to overwrite.
    pub fn save(&self, path: &Path) -> Result<(), IdentityError> {
        if path.exists() {
            return Err(IdentityError::KeyFileExists);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| IdentityError::KeyFileIo(e.to_string()))?;
        }
        let contents = serde_json::to_string_pretty(&KeyFile {
            private_key_hex: hex::encode(self.private),
            public_key_hex: self.public.to_hex(),
        })
        .expect("key file struct serializes");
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
        file.write_all(contents.as_bytes())
            .map_err(|e| IdentityError::KeyFileIo(e.to_string()))?;
        Ok(())
    }
}

impl fmt::Debug for DeviceKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never expose the private key through Debug formatting.
        write!(f, "DeviceKeypair(pub {})", self.public.fingerprint())
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct KeyFile {
    private_key_hex: String,
    public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    BadKeyHex,
    BadKeyLen,
    SmallOrderKey,
    Keygen,
    KeyFileExists,
    KeyFilePermissions { mode: u32 },
    KeyFileIo(String),
    KeyFileParse(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadKeyHex => write!(f, "key is not valid hex"),
            Self::BadKeyLen => write!(f, "key must be exactly 32 bytes (64 hex chars)"),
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
        }
    }
}

impl Error for IdentityError {}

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
    fn verification_code_matches_spec_test_vector() {
        let a = PublicKey(core::array::from_fn(|i| (i + 1) as u8));
        let b = PublicKey(core::array::from_fn(|i| 0x80u8.wrapping_add(i as u8)));
        assert_eq!(
            verification_code(a, b),
            "96328 80093 81453 53119 85971 44568"
        );
    }

    #[test]
    fn verification_code_is_order_independent() {
        let a = PublicKey(core::array::from_fn(|i| (i + 1) as u8));
        let b = PublicKey(core::array::from_fn(|i| 0x80u8.wrapping_add(i as u8)));
        assert_eq!(verification_code(a, b), verification_code(b, a));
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
    fn debug_never_contains_private_key() {
        let kp = DeviceKeypair::generate().expect("keygen");
        let private_hex = hex::encode(kp.private_bytes());
        let debug = format!("{kp:?}");
        assert!(!debug.contains(&private_hex));
    }
}
