//! Key hygiene: the raw-bytes key constructor refuses small-order points; a
//! failed private-key write removes the file it created; a device key is
//! published only after its temporary copy is complete and synced; and on
//! Unix a key file reached through a final-component symlink is refused.

use std::{
    path::PathBuf,
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};

use super::*;

/// An order-8 X25519 point from the libsodium blocklist. Every honest private
/// key computes an all-zero Diffie-Hellman result against it, so a peer can
/// claim it as its static key without knowing a matching private key. Other
/// modules' tests use it as
/// their small-order sample.
pub(crate) const ORDER_EIGHT_POINT: [u8; KEY_LEN] = [
    0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
    0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
];

/// The other order-8 point from the same list.
const OTHER_ORDER_EIGHT_POINT: [u8; KEY_LEN] = [
    0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
    0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
];

/// Little-endian encoding of a small value plus an offset from the field
/// prime p = 2^255 - 19, written out here rather than copied from the
/// production blocklist so the two lists are checked against each other.
fn p_plus(offset: i8) -> [u8; KEY_LEN] {
    let mut bytes = [0xffu8; KEY_LEN];
    bytes[31] = 0x7f;
    bytes[0] = (0xed_i16 + i16::from(offset)) as u8;
    bytes
}

/// Every small-order encoding, each also with bit 255 set: X25519 ignores
/// that bit, so the flipped spelling names the same point.
fn small_order_encodings() -> Vec<[u8; KEY_LEN]> {
    let mut one = [0u8; KEY_LEN];
    one[0] = 1;
    let canonical = [
        [0u8; KEY_LEN],
        one,
        ORDER_EIGHT_POINT,
        OTHER_ORDER_EIGHT_POINT,
        p_plus(-1),
        p_plus(0),
        p_plus(1),
    ];
    canonical
        .into_iter()
        .flat_map(|bytes| {
            let mut high = bytes;
            high[31] |= 0x80;
            [bytes, high]
        })
        .collect()
}

#[test]
fn raw_key_bytes_of_small_order_are_refused() {
    for bytes in small_order_encodings() {
        // Independent of the blocklist: a clamped scalar is a multiple of the
        // cofactor 8, so it sends every small-order point to the all-zero
        // result. This proves each sample really is small-order.
        assert_eq!(
            MontgomeryPoint(bytes).mul_clamped([0x42; 32]).to_bytes(),
            [0; KEY_LEN],
            "sample {} is not small-order",
            hex::encode(bytes)
        );
        assert_eq!(
            PublicKey::try_from_bytes(bytes),
            Err(IdentityError::SmallOrderKey),
            "small-order key {} was accepted",
            hex::encode(bytes)
        );
    }
}

#[test]
fn raw_key_bytes_of_real_keys_are_accepted() {
    for _ in 0..16 {
        let key = DeviceKeypair::generate().unwrap().public();
        assert_eq!(PublicKey::try_from_bytes(key.0), Ok(key));
    }
    // The fed-wire fingerprint vector's key is not a curve point anyone
    // holds, but it is not small-order and must keep round-tripping.
    let vector: [u8; KEY_LEN] = core::array::from_fn(|i| (i + 1) as u8);
    assert_eq!(PublicKey::try_from_bytes(vector), Ok(PublicKey(vector)));
}

fn test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fed-key-hygiene-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

struct ProtectionHookReset;

impl Drop for ProtectionHookReset {
    fn drop(&mut self) {
        KEY_PROTECTION_HOOK.with(|hook| hook.set(None));
    }
}

/// The owner-protection step runs after the file is created and before any
/// key byte is written, so denying it is a write that fails after creation.
/// Nothing may stay behind: not at the final name, and not at a temporary
/// name that no later run would ever clean up.
#[test]
fn a_failed_key_write_leaves_no_file_at_any_name() {
    let dir = test_dir("failed-write");
    KEY_PROTECTION_HOOK.with(|hook| {
        hook.set(Some(|_| {
            Err(IdentityError::KeyFileIo("owner protection denied".into()))
        }))
    });
    let _reset = ProtectionHookReset;

    let device = DeviceKeypair::generate().unwrap();
    assert!(device.save(&dir.join("device.key")).is_err());
    assert!(PushSealKeypair::generate()
        .save(&dir.join("push.key"))
        .is_err());
    assert!(PushSealKeypair::generate()
        .replace(&dir.join("push-replaced.key"))
        .is_err());

    assert_eq!(
        entry_names(&dir),
        Vec::<String>::new(),
        "a failed key write must remove the file it created"
    );
    fs::remove_dir_all(dir).unwrap();
}

/// A device key appears at its final name only once it is fully written:
/// the save stages and syncs a temporary copy, then publishes it. Writing at
/// the final name directly would let a crash leave a truncated key there.
#[test]
fn a_device_key_is_published_only_once_complete() {
    let dir = test_dir("publish-complete");
    let path = dir.join("device.key");
    let barrier = Arc::new(Barrier::new(2));
    let device = DeviceKeypair::generate().unwrap();
    let expected = device.public();
    let saver = {
        let path = path.clone();
        let barrier = barrier.clone();
        thread::spawn(move || {
            // The save blocks here after staging, until this test lets it go.
            KEY_PUBLICATION_BARRIER.with(|hook| *hook.borrow_mut() = Some(barrier));
            device.save(&path)
        })
    };

    let deadline = Instant::now() + Duration::from_secs(30);
    let staged_before_published = loop {
        if path.exists() {
            break false;
        }
        let staged = fs::read_dir(&dir).unwrap().flatten().any(|entry| {
            entry.file_name().to_string_lossy().starts_with('.')
                && fs::read(entry.path())
                    .map(|bytes| serde_json::from_slice::<KeyFile>(&bytes).is_ok())
                    .unwrap_or(false)
        });
        if staged {
            break true;
        }
        assert!(
            Instant::now() < deadline,
            "the save neither staged nor published its key"
        );
        thread::sleep(Duration::from_millis(5));
    };
    assert!(
        staged_before_published && !path.exists(),
        "the key must be complete under a temporary name before the final name appears"
    );

    barrier.wait();
    assert_eq!(saver.join().unwrap(), Ok(()));
    assert_eq!(DeviceKeypair::load(&path).unwrap().public(), expected);
    assert_eq!(
        entry_names(&dir),
        vec!["device.key".to_string()],
        "the temporary copy must be removed after publication"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn key_save_syncs_each_new_directory_entry_from_the_deepest_up() {
    let root = test_dir("nested-publication");
    let check = |name, save: &dyn Fn(&Path) -> Result<(), IdentityError>| {
        let top = root.join(name);
        let bottom = top.join("child");
        let path = bottom.join("key.json");
        KEY_DIRECTORY_SYNCS.with(|syncs| *syncs.borrow_mut() = Some(Vec::new()));
        let result = save(&path);
        let syncs = KEY_DIRECTORY_SYNCS.with(|syncs| syncs.borrow_mut().take().unwrap());
        assert!(path.is_file());
        result.unwrap();
        assert_eq!(syncs, [bottom, top, root.clone()]);
    };
    check("device", &|path| DeviceKeypair::generate()?.save(path));
    check("push-save", &|path| PushSealKeypair::generate().save(path));
    check("push-replace", &|path| {
        PushSealKeypair::generate().replace(path)
    });
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
fn assert_refused_as_not_regular<T: fmt::Debug>(result: Result<T, IdentityError>, what: &str) {
    match result {
        Err(IdentityError::KeyFileIo(message)) if message.contains("regular file") => {}
        other => panic!("{what} through a symlink was not refused: {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn key_file_mode_refusal_reports_special_bits() {
    use std::os::unix::fs::PermissionsExt;

    let dir = test_dir("special-mode");
    let path = dir.join("device.key");
    let key = DeviceKeypair::generate().unwrap();
    key.save(&path).unwrap();
    assert_eq!(DeviceKeypair::load(&path).unwrap().public(), key.public());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o1600)).unwrap();
    let result = DeviceKeypair::load(&path);
    fs::remove_dir_all(dir).unwrap();
    let error = result.unwrap_err();
    assert_eq!(error, IdentityError::KeyFilePermissions { mode: 0o1600 });
    assert!(error.to_string().contains("1600"));
}

/// A symlink to a valid 0600 key passes a mode check that follows links, so
/// the link itself must be refused. The real files are the controls.
#[cfg(unix)]
#[test]
fn a_symlinked_key_file_is_refused() {
    let dir = test_dir("symlink");
    let device_path = dir.join("device.key");
    let device = DeviceKeypair::generate().unwrap();
    device.save(&device_path).unwrap();
    let push_path = dir.join("push.key");
    let push = PushSealKeypair::generate();
    push.save(&push_path).unwrap();

    assert_eq!(
        DeviceKeypair::load(&device_path).unwrap().public(),
        device.public()
    );
    assert_eq!(
        PushSealKeypair::load(&push_path).unwrap().public(),
        push.public()
    );

    let device_link = dir.join("device-link.key");
    std::os::unix::fs::symlink(&device_path, &device_link).unwrap();
    let push_link = dir.join("push-link.key");
    std::os::unix::fs::symlink(&push_path, &push_link).unwrap();

    assert_refused_as_not_regular(DeviceKeypair::load(&device_link), "device key load");
    assert_refused_as_not_regular(
        DeviceKeypair::upgrade_with_signing_key(&device_link),
        "device key upgrade",
    );
    assert_refused_as_not_regular(PushSealKeypair::load(&push_link), "push key load");
    fs::remove_dir_all(dir).unwrap();
}
