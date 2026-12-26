use super::*;
use crate::store::FedStore;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::rdv::{DecimalString, LocalTombstoneRecord};

fn temp_root(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("fed-cli-{label}-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&root).unwrap();
    root
}

fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

fn open_store(path: &Path) -> FedStore {
    FedStore::open(&StorageDescriptor {
        module_id: "fed-cli-hygiene".into(),
        storage_namespace: "fed-cli-hygiene".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    })
    .unwrap()
}

/// The words of each `ck …` command in the texts of a source file.
fn printed_commands(source: &str) -> Vec<Vec<String>> {
    let lines: Vec<_> = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect();
    // A text can go on in the next line after a backslash.
    let joined = lines.join("\n");
    let mut parts = joined.split("\\\n");
    let mut text = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        text.push_str(part.trim_start());
    }
    let is_letter = |letter: char| letter.is_ascii_lowercase() || letter == '-';
    text.match_indices("ck ")
        .filter(|(start, _)| !text[..*start].ends_with(|before: char| before.is_alphanumeric()))
        .map(|(start, found)| {
            let mut words = Vec::new();
            for word in text[start + found.len()..].split(' ') {
                let end = word.find(|letter: char| !is_letter(letter));
                let name = &word[..end.unwrap_or(word.len())];
                if !name.is_empty() {
                    words.push(name.to_owned());
                }
                if end.is_some() || name.is_empty() {
                    break;
                }
            }
            words
        })
        .collect()
}

#[test]
fn every_command_that_health_names_exists() {
    /// Commands of `ck` itself, which this program's help doesn't list.
    const OF_CK: [&str; 2] = ["account", "doctor"];

    let health = printed_commands(include_str!("../../../fed-runtime/src/runtime/health.rs"));
    let count = |command: &str| health.iter().filter(|words| words[0] == command).count();
    assert!(count("account") > 0 && count("doctor") == 2, "{health:?}");

    let phones = printed_commands(include_str!(
        "../../../fed-store/src/android_proof/wording.rs"
    ));
    assert!(phones
        .iter()
        .any(|words| words[..2] == ["callosum", "pair"]));
    let settings = printed_commands(include_str!("../settings_health.rs"));
    for words in [health, phones, settings].concat() {
        let printed = format!("ck {} ", words.join(" "));
        if words[0] != "callosum" {
            assert!(OF_CK.contains(&words[0].as_str()), "{printed}");
            continue;
        }
        let rest: Vec<_> = words[1..].iter().map(String::as_str).collect();
        // The help of an unknown command is that of the whole program.
        let known = help::for_args(&args(&rest)).command();
        assert_ne!(known, "ck callosum", "{printed}");
        assert!(printed.starts_with(&format!("{known} ")), "{printed}");
    }
}

/// A profile kept behind a symbolic link (a dotfiles checkout, say) stays a
/// link after an edit, and the edit lands in the file the link points to.
#[cfg(unix)]
#[test]
fn atomic_replace_writes_through_a_symbolic_link() {
    let root = temp_root("atomic-symlink");
    let real_dir = root.join("dotfiles");
    fs::create_dir_all(&real_dir).unwrap();
    let real = real_dir.join("profile.json");
    fs::write(&real, b"old\n").unwrap();
    // A relative target, resolved against the link's own directory.
    let link = root.join("profile.json");
    std::os::unix::fs::symlink("dotfiles/profile.json", &link).unwrap();
    // A link to the link, so the chain is followed to its end.
    let outer = root.join("outer.json");
    std::os::unix::fs::symlink(&link, &outer).unwrap();

    atomic_replace(&outer, b"new\n").unwrap();

    for kept in [&outer, &link] {
        assert!(
            fs::symlink_metadata(kept).unwrap().file_type().is_symlink(),
            "the edit replaced the symbolic link with a regular file: {}",
            kept.display()
        );
    }
    assert_eq!(fs::read(&real).unwrap(), b"new\n");
    fs::remove_dir_all(root).unwrap();
}

/// The trust export replaces the output file rather than rewriting it in
/// place, so a reader holding the earlier export (here, a hard link to it)
/// never sees a half-written document.
#[cfg(unix)]
#[test]
fn trust_export_replaces_the_output_file_instead_of_truncating_it() {
    let root = temp_root("trust-export");
    let output = root.join("trust.json");
    fs::write(&output, b"earlier export\n").unwrap();
    let earlier = root.join("earlier.json");
    fs::hard_link(&output, &earlier).unwrap();

    write_trust_export(&output, b"new export\n").unwrap();

    assert_eq!(fs::read(&output).unwrap(), b"new export\n");
    assert_eq!(
        fs::read(&earlier).unwrap(),
        b"earlier export\n",
        "the export rewrote the earlier file in place"
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn trust_export_replacement_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let root = temp_root("trust-export-mode");
    let output = root.join("trust.json");
    fs::write(&output, b"earlier export\n").unwrap();
    fs::set_permissions(&output, fs::Permissions::from_mode(0o644)).unwrap();
    write_trust_export(&output, b"new export\n").unwrap();
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(windows)]
#[test]
fn trust_export_replacement_preserves_owner_only_dacl() {
    fn protected(path: &Path) -> bool {
        let output = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ErrorActionPreference = 'Stop'; (Get-Acl -LiteralPath $env:CALLOSUM_TEST_ACL_PATH).AreAccessRulesProtected",
            ])
            .env("CALLOSUM_TEST_ACL_PATH", path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        match String::from_utf8(output.stdout).unwrap().trim() {
            "True" => true,
            "False" => false,
            result => panic!("unexpected ACL status: {result}"),
        }
    }

    let root = temp_root("trust-export-acl");
    let plain = root.join("inherits.json");
    let output = root.join("trust.json");
    fs::write(&plain, b"control").unwrap();
    assert!(!protected(&plain), "control must inherit access rules");
    write_trust_export(&output, b"earlier export\n").unwrap();
    assert!(protected(&output), "first export must disable inheritance");
    write_trust_export(&output, b"new export\n").unwrap();
    assert_eq!(fs::read(&output).unwrap(), b"new export\n");
    assert!(
        protected(&output),
        "the replacement must disable inheritance"
    );
    fs::remove_dir_all(root).unwrap();
}

fn tombstone() -> LocalTombstoneRecord {
    LocalTombstoneRecord {
        x25519_pubkey_hex: "22".repeat(32),
        enrollment_id: "removed".into(),
        generation: DecimalString::from(1),
        supersession_generation: None,
        issued_at_ms: DecimalString::from(2),
    }
}

#[test]
fn expose_edit_prints_the_edit_even_when_no_device_uses_the_group() {
    for (action, expected) in [
        (
            "add",
            "Added tool stub/echo to profile unused.\nNo paired device uses profile unused.",
        ),
        ("remove", "Removed tool stub/echo from profile unused."),
    ] {
        let mut output = Vec::new();
        write_expose_edit_result(
            action,
            "unused",
            "stub",
            ("tool", "echo"),
            &serde_json::json!({"devices": []}),
            &mut output,
        )
        .unwrap();
        assert_eq!(String::from_utf8(output).unwrap().trim_end(), expected);
    }
}

#[test]
fn expose_add_reports_profile_creation_and_device_use() {
    for (created, devices, expected) in [
        (true, serde_json::json!([]), "Added tool stub/echo to profile mobile.\nCreated new profile mobile; no paired device uses it yet.\n"),
        (false, serde_json::json!([]), "Added tool stub/echo to profile mobile.\nNo paired device uses profile mobile.\n"),
        (true, serde_json::json!([{"name":"Phone","verified":false}]), "Added tool stub/echo to profile mobile.\nPhone verified=false\n"),
        (false, serde_json::json!([{"name":"Phone","verified":true}]), "Added tool stub/echo to profile mobile.\nPhone verified=true\n"),
    ] {
        let mut output = Vec::new();
        write_expose_edit_result("add", "mobile", "stub", ("tool", "echo"),
            &serde_json::json!({"changed":true,"created":created,"devices":devices}), &mut output).unwrap();
        assert_eq!(String::from_utf8(output).unwrap(), expected);
    }
    let mut output = Vec::new();
    write_expose_edit_result(
        "add",
        "mobile",
        "stub",
        ("tool", "echo"),
        &serde_json::json!({"changed":true,"devices":[],"used_for_future_devices":true}),
        &mut output,
    )
    .unwrap();
    assert_eq!(String::from_utf8(output).unwrap(), "Added tool stub/echo to profile mobile.\nProfile mobile is used by devices that another computer adds.\n");
}

#[test]
fn expose_share_edits_send_the_operation_and_report_daemon_noops() {
    let args = [
        "--share",
        "--profile",
        "mobile",
        "--module",
        "occipital",
        "--operation",
        "upload.place",
    ]
    .map(OsString::from);
    for (action, changed, expected) in [
        (
            "add",
            true,
            "Added share-sheet operation occipital/upload.place to profile mobile.\nNo paired device uses profile mobile.\n",
        ),
        (
            "remove",
            true,
            "Removed share-sheet operation occipital/upload.place from profile mobile.\n",
        ),
        ("add", false, "Nothing changed.\nNo paired device uses profile mobile.\n"),
        ("remove", false, "Nothing changed.\n"),
    ] {
        let mut output = Vec::new();
        expose_edit_with(
            &args,
            action,
            |method, params| {
                assert_eq!(method, crate::trust_management::EXPOSE_EDIT);
                assert_eq!(
                    params,
                    serde_json::json!({
                        "add": action == "add", "group": "mobile", "module": "occipital",
                        "tool": null, "operation": "upload.place", "share": true
                    })
                );
                Ok(serde_json::json!({"changed": changed, "devices": []}))
            },
            &mut output,
        )
        .unwrap();
        assert_eq!(output, expected.as_bytes());
    }
}

#[test]
fn expose_share_edits_reject_a_tool_or_missing_operation() {
    for action in ["add", "remove"] {
        for axis in [&["--tool", "upload"][..], &[]] {
            let args: Vec<_> = ["--profile", "mobile", "--module", "occipital", "--share"]
                .into_iter()
                .chain(axis.iter().copied())
                .map(OsString::from)
                .collect();
            let error = expose_edit_with(
                &args,
                action,
                |_, _| panic!("invalid args reached daemon"),
                Vec::new(),
            )
            .unwrap_err();
            assert_eq!(error.message, "--share requires --operation, not --tool");
        }
    }
}

#[test]
fn expose_show_appends_share_operations_by_group_even_without_a_device() {
    let identity = DeviceKeypair::generate().unwrap();
    let peer = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    let profile = Profile::parse(&serde_json::json!({
        "expose_profiles": {
            "mobile": {
                "expose": [{"module": "occipital", "operation": "upload.place"}],
                "share_operations": [{"module": "occipital", "operation": "upload.place"}]
            },
            "unused": {
                "expose": [{"module": "notes", "operation": "read"}],
                "share_operations": [{"module": "notes", "operation": "read"}]
            }
        },
        "peers": [{"name": "phone", "public_key_hex": peer, "expose_profile": "mobile", "bind_identity": {"session": "mobile"}}]
    }).to_string(), identity.public()).unwrap();
    assert_eq!(
        render_exposures(&profile),
        format!(
            "phone {peer}\n  occipital operation upload.place\n\
         Share-sheet operations for profile mobile:\n  occipital operation upload.place\n\
         Share-sheet operations for profile unused:\n  notes operation read\n"
        )
    );
}

/// Replacing a daemon-owned token and pin must not remove stored revocations.
/// Legacy join and acknowledgement lists are discarded during the startup copy.
#[test]
fn daemon_login_keeps_store_tombstones_and_replaces_the_token_and_pin() {
    let root = temp_root("login-merge");
    let path = root.join("credential.json");
    write_credential(
        &path,
        &RendezvousCredential {
            device_token: "old-token".into(),
            account_signing_key: AccountSigningKeyPin {
                key_id: "old-key".into(),
                ed25519_pubkey_hex: "aa".repeat(32),
            },
            device_joined: vec![DeviceJoinedNotice {
                fingerprint: "joined".into(),
                x25519_pubkey_hex: "11".repeat(32),
                name: "peer".into(),
                platform: "macos".into(),
                issued_at_ms: DecimalString::from(1),
            }],
            acked_device_fingerprints: vec!["acked".into()],
            tombstones: vec![tombstone()],
        },
    )
    .unwrap();

    let source = crate::secret_source::SecretSource::for_test(
        &path,
        std::sync::Arc::new(DeviceKeypair::generate().unwrap()),
    )
    .unwrap();
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("new-key", [7; 32]).pin();
    source
        .publish_sign_in("new-token".into(), pin.clone())
        .unwrap();
    let current = source.credential().unwrap();
    assert_eq!(current.device_token, "new-token");
    assert_eq!(current.account_signing_key, pin);
    assert_eq!(
        current.tombstones,
        vec![tombstone()],
        "signing in again dropped stored revocations"
    );
    assert!(current.device_joined.is_empty());
    assert!(current.acked_device_fingerprints.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        serde_json::json!({
            "device_token": "new-token",
            "pin_digest": cortexkit_fed_client::credential_pin_digest("", &pin),
        })
    );
    drop(source);
    fs::remove_dir_all(root).unwrap();
}

/// A missing or legacy credential backend can be repaired by the daemon without
/// requiring the CLI to open or overwrite that backend.
#[test]
fn daemon_login_repairs_a_missing_or_legacy_credential() {
    let root = temp_root("login-fresh");
    let path = root.join("credential.json");
    for _ in 0..2 {
        let source = crate::secret_source::SecretSource::for_test(
            &path,
            std::sync::Arc::new(DeviceKeypair::generate().unwrap()),
        )
        .unwrap();
        let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("key", [6; 32]).pin();
        source.publish_sign_in("token".into(), pin).unwrap();
        let current = source.credential().unwrap();
        assert_eq!(current.device_token, "token");
        assert!(current.tombstones.is_empty());
        fs::write(&path, "legacy-token\n").unwrap();
    }
    fs::remove_dir_all(root).unwrap();
}

/// A leading store flag does not change the `ack` action or its help path.
#[test]
fn devices_reads_the_subcommand_after_flags_and_points_to_its_help() {
    let root = temp_root("devices-usage");
    let store = root.join("store.db");
    drop(open_store(&store));
    let store_text = store.to_str().unwrap();

    // Flag first, then `ack`: an ack request, not a stray credential path.
    let error = run(args(&[
        "devices", "--store", store_text, "ack", "a", "b", "c",
    ]))
    .unwrap_err();
    assert!(
        error.message.contains("unexpected argument \"b\""),
        "{error}"
    );
    assert!(
        error.message.contains("ck callosum devices ack --help"),
        "{error}"
    );
    run(args(&[
        "devices",
        "--store",
        store_text,
        "ack",
        "fingerprint",
    ]))
    .unwrap_or_else(|error| panic!("an ack after --store was refused: {}", error.message));

    for (words, problem, help) in [
        (
            vec!["devices", "one", "two", "--store", store_text],
            "unexpected argument \"one\"",
            "ck callosum devices --help",
        ),
        (
            vec!["devices", "ack", "--store", store_text],
            "missing required argument <fingerprint>",
            "ck callosum devices ack --help",
        ),
    ] {
        let error = run(args(&words)).unwrap_err();
        assert!(error.message.contains(problem), "{words:?}: {error}");
        assert!(error.message.contains(help), "{words:?}: {error}");
    }
    // The two legacy shapes still point at the replacement flag.
    for words in [
        vec!["devices", "credential.json", "--store", store_text],
        vec![
            "devices",
            "ack",
            "credential.json",
            "fingerprint",
            "--store",
            store_text,
        ],
    ] {
        let error = run(args(&words)).unwrap_err();
        assert!(
            error
                .message
                .contains("devices no longer accepts a credential path"),
            "{words:?}: {}",
            error.message
        );
    }
    fs::remove_dir_all(root).unwrap();
}

fn join_notice(
    device: PublicKey,
    name: &str,
    platform: &str,
    issued_at_ms: &str,
) -> crate::store::DeviceJoinedNoticeRow {
    crate::store::DeviceJoinedNoticeRow {
        join_event_id: format!("join-{issued_at_ms}"),
        device_pubkey: device.to_hex(),
        device_name: name.into(),
        platform: platform.into(),
        issued_at_ms: issued_at_ms.into(),
        acked_at_ms: None,
    }
}

#[test]
fn a_new_device_is_shown_once_in_words_with_both_answers() {
    let [phone, laptop, nameless] =
        [1, 2, 3].map(|byte| PublicKey::from_hex(&hex::encode([byte; 32])).unwrap());
    let entry = |heading: &str, device: PublicKey| {
        let fingerprint = device.fingerprint();
        format!(
            "  {heading}
    You don't know it? Remove it with `ck callosum devices remove {fingerprint}`.
    You do? Hide this with `ck callosum devices ack {fingerprint}`.
"
        )
    };
    assert_eq!(join_notices_text(&[]), "");
    assert_eq!(
        join_notices_text(&[join_notice(phone, "iPhone", "ios", "1798034700000")]),
        format!(
            "New in your account since you last looked:\n{}",
            entry("iPhone (iOS), joined on 2026-12-23 14:05 UTC", phone)
        )
    );
    // The phone joined twice. Names come from the devices themselves.
    assert_eq!(
        join_notices_text(&[
            join_notice(phone, "Old name", "ios", "1000"),
            join_notice(laptop, "Lap\u{1b}[2J\ntop\u{202e}", "linux", "60000"),
            join_notice(phone, "New name", "ios", "120000"),
            join_notice(nameless, "\u{200b} ", "android", "180000"),
        ]),
        format!(
            "New in your account since you last looked:\n{}{}{}",
            entry("Lap[2Jtop (Linux), joined on 1970-01-01 00:01 UTC", laptop),
            entry("New name (iOS), joined on 1970-01-01 00:02 UTC", phone),
            entry(
                "A device without a name (Android), joined on 1970-01-01 00:03 UTC",
                nameless
            )
        )
    );
}

/// The printed commands have to work as they are. The removal then says how to sign in.
#[test]
fn the_commands_beside_a_new_device_are_accepted() {
    let root = temp_root("join-notice-commands");
    let store_path = root.join("store.db");
    let store = open_store(&store_path);
    let device = fed_core::identity::DeviceKeypair::generate()
        .unwrap()
        .public();
    store
        .rdv_insert_join_notice("join", device, "Phone", "ios", "1", "")
        .unwrap();
    let text =
        join_notices_text(&crate::store::rdv_cli_unanswered_join_notices(&store_path).unwrap());
    let command = |action: &str| -> Vec<String> {
        let start = text
            .find(&format!("ck callosum devices {action} "))
            .unwrap();
        let command = text[start..].split('`').next().unwrap();
        command.split(' ').skip(2).map(str::to_owned).collect()
    };
    let store_text = store_path.to_str().unwrap();
    let mut ack = command("ack");
    ack.extend(["--store".into(), store_text.into()]);
    run(ack.iter().map(OsString::from).collect()).unwrap();
    assert_eq!(store.rdv_ack_outbox().unwrap().len(), 1);
    assert!(crate::store::rdv_cli_unanswered_join_notices(&store_path)
        .unwrap()
        .is_empty());
    assert_eq!(
        command("remove"),
        ["devices", "remove", &device.fingerprint()]
    );
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

/// The old phone or computer is still paired when a person reads this advice.
/// `ck callosum roster retire` only deletes a leftover key, and refuses the key of a
/// device that is still paired.
#[test]
fn the_page_says_to_unpair_a_device_that_was_replaced() {
    let page = include_str!("../../../../docs/module/callosum.md");
    let advice = page
        .split("\n- ")
        .find(|item| item.starts_with("A device that got a new key"))
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for command in ["ck callosum unpair <device>", "ck callosum devices list"] {
        assert!(advice.contains(command), "{command}: {advice}");
    }
    assert!(!advice.contains("roster retire"), "{advice}");
}

#[test]
fn the_page_says_where_to_stop_alerts_after_removing_a_computer_on_a_phone() {
    let page = include_str!("../../../../docs/module/callosum.md");
    let (_, unpair) = page.split_once("- **Unpair a device here.**").unwrap();
    let (unpair, _) = unpair.split_once("\n- **").unwrap();
    let advice = unpair.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(advice.contains("If you remove a computer on your phone, that computer still sends alerts to the phone. To stop the alerts, unpair the phone on that computer, too."));
}

#[test]
fn the_page_says_to_move_the_hub_before_unpairing_or_removing_it() {
    let page = include_str!("../../../../docs/module/callosum.md");
    let (_, section) = page.split_once("### Remove a device\n").unwrap();
    let (section, _) = section.split_once("\n### ").unwrap();
    let (unpair, remove) = section
        .split_once("- **Remove a device from your account.**")
        .unwrap();
    for (advice, verb) in [(unpair, "unpairing"), (remove, "removing")] {
        let advice = advice.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(advice.contains(&format!(
            "If you're {verb} your main computer, run `ck hub move <a computer that stays>` first."
        )));
    }
}
