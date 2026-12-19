//! Every daemon test rig must run callosum with LAN discovery off. Otherwise
//! each local test run multicasts an mDNS advertisement on the owner's real
//! network, and under per-module macOS privacy each rig's callosum (a cached
//! binary with no Local Network grant) can raise an unattended permission
//! prompt. `common::rig_profile` sets the two keys; this test fails if any
//! fed profile written by a test (a `json!` block naming `"device_key_path"`)
//! bypasses it without disabling mDNS itself.
//! A listener must also request port zero: choosing a free port and releasing
//! its probe socket leaves a race before callosum binds it. A rig that must
//! not listen says so with an empty `listen_addr`. Leaving `listen_addr` out is
//! refused too, because callosum's own default listens on every network on
//! port 7841.
//!
//! The scanner walks Rust source by hand rather than matching lines, so that a
//! profile split across lines is still found and an example inside a comment
//! or string literal (this file's own planted cases included) is not counted
//! as a real profile.

use std::{fs, path::Path};

#[derive(Debug)]
struct ProfileUse {
    line: usize,
    compliant: bool,
    ephemeral_listener: bool,
}

fn skip_quoted(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index = (index + 2).min(bytes.len()),
            b'"' => return index + 1,
            _ => index += 1,
        }
    }
    bytes.len()
}

fn raw_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start;
    if bytes.get(index) == Some(&b'b') {
        index += 1;
    }
    if bytes.get(index) != Some(&b'r') {
        return None;
    }
    index += 1;
    let hashes_start = index;
    while bytes.get(index) == Some(&b'#') {
        index += 1;
    }
    let hash_count = index - hashes_start;
    if bytes.get(index) != Some(&b'"') {
        return None;
    }
    index += 1;
    while index < bytes.len() {
        if bytes[index] == b'"'
            && bytes[index + 1..]
                .iter()
                .take(hash_count)
                .filter(|byte| **byte == b'#')
                .count()
                == hash_count
            && (index + 1 + hash_count == bytes.len() || bytes[index + 1 + hash_count] != b'#')
        {
            return Some(index + 1 + hash_count);
        }
        index += 1;
    }
    Some(bytes.len())
}

fn skip_comment_or_string(bytes: &[u8], index: usize) -> Option<usize> {
    if bytes.get(index..index + 2) == Some(b"//") {
        let newline = bytes[index..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(bytes.len(), |offset| index + offset + 1);
        return Some(newline);
    }
    if bytes.get(index..index + 2) == Some(b"/*") {
        let mut cursor = index + 2;
        let mut depth = 1usize;
        while cursor < bytes.len() && depth > 0 {
            if bytes.get(cursor..cursor + 2) == Some(b"/*") {
                depth += 1;
                cursor += 2;
            } else if bytes.get(cursor..cursor + 2) == Some(b"*/") {
                depth -= 1;
                cursor += 2;
            } else {
                cursor += 1;
            }
        }
        return Some(cursor);
    }
    raw_string_end(bytes, index)
        .or_else(|| (bytes.get(index) == Some(&b'"')).then(|| skip_quoted(bytes, index)))
}

fn macro_end(bytes: &[u8], open: usize) -> Option<usize> {
    let closing = match bytes.get(open)? {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        _ => return None,
    };
    let mut stack = vec![closing];
    let mut index = open + 1;
    while index < bytes.len() {
        if let Some(end) = skip_comment_or_string(bytes, index) {
            index = end;
            continue;
        }
        match bytes[index] {
            b'(' => stack.push(b')'),
            b'[' => stack.push(b']'),
            b'{' => stack.push(b'}'),
            close @ (b')' | b']' | b'}') => {
                if stack.pop() != Some(close) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

fn has_false_field(body: &[u8], field: &[u8]) -> bool {
    body.windows(field.len())
        .enumerate()
        .any(|(start, window)| {
            if window != field {
                return false;
            }
            let mut index = start + field.len();
            while body.get(index).is_some_and(u8::is_ascii_whitespace) {
                index += 1;
            }
            if body.get(index) != Some(&b':') {
                return false;
            }
            index += 1;
            while body.get(index).is_some_and(u8::is_ascii_whitespace) {
                index += 1;
            }
            body.get(index..index + 5) == Some(b"false")
                && body
                    .get(index + 5)
                    .is_none_or(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_')
        })
}

fn wraps_with_rig_profile(source: &str, macro_start: usize) -> bool {
    let before_macro = source[..macro_start].trim_end();
    before_macro
        .strip_suffix("rig_profile(")
        .is_some_and(|prefix| {
            prefix
                .chars()
                .next_back()
                .is_none_or(|character| !character.is_ascii_alphanumeric() && character != '_')
        })
}

fn has_only_ephemeral_listener(body: &[u8]) -> bool {
    let field = b"\"listen_addr\"";
    let mut found = false;
    let mut index = 0;
    while index < body.len() {
        if body.get(index..index + field.len()) == Some(field) {
            found = true;
            index += field.len();
            while body.get(index).is_some_and(u8::is_ascii_whitespace) {
                index += 1;
            }
            if body.get(index) != Some(&b':') {
                return false;
            }
            index += 1;
            while body.get(index).is_some_and(u8::is_ascii_whitespace) {
                index += 1;
            }
            if body.get(index) != Some(&b'"') {
                return false;
            }
            let end = skip_quoted(body, index);
            let value = serde_json::from_slice::<String>(&body[index..end]).ok();
            let dial_out_only = value.as_deref() == Some("");
            let address = value.and_then(|value| value.parse::<std::net::SocketAddr>().ok());
            if !dial_out_only && !address.is_some_and(|address| address.port() == 0) {
                return false;
            }
            index = end;
        } else if let Some(end) = skip_comment_or_string(body, index) {
            index = end;
        } else {
            index += 1;
        }
    }
    found
}

fn profile_uses(source: &str) -> Vec<ProfileUse> {
    let bytes = source.as_bytes();
    let mut profiles = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if let Some(end) = skip_comment_or_string(bytes, index) {
            index = end;
            continue;
        }
        if bytes.get(index..index + 5) == Some(b"json!")
            && (index == 0 || !bytes[index - 1].is_ascii_alphanumeric() && bytes[index - 1] != b'_')
        {
            let mut open = index + 5;
            while bytes.get(open).is_some_and(u8::is_ascii_whitespace) {
                open += 1;
            }
            if matches!(bytes.get(open), Some(b'(' | b'[' | b'{')) {
                if let Some(end) = macro_end(bytes, open) {
                    let body = &bytes[open + 1..end];
                    if body
                        .windows(b"\"device_key_path\"".len())
                        .any(|window| window == b"\"device_key_path\"")
                    {
                        let wrapped = wraps_with_rig_profile(source, index);
                        let disabled = has_false_field(body, b"\"mdns_advertise\"");
                        profiles.push(ProfileUse {
                            line: source[..index]
                                .bytes()
                                .filter(|byte| *byte == b'\n')
                                .count()
                                + 1,
                            compliant: wrapped || disabled,
                            ephemeral_listener: has_only_ephemeral_listener(body),
                        });
                    }
                    index = end + 1;
                    continue;
                }
            }
        }
        index += 1;
    }
    profiles
}

fn prove_scanner_examples() {
    let violation = r#"let profile = json!({"device_key_path": "key"});"#;
    let violation_uses = profile_uses(violation);
    assert_eq!(violation_uses.len(), 1);
    assert!(!violation_uses[0].compliant);

    let lookalike =
        profile_uses(r#"let profile = another_rig_profile(json!({"device_key_path": "key"}));"#);
    assert_eq!(lookalike.len(), 1);
    assert!(!lookalike[0].compliant);

    let compliant = r#"
        let wrapped = rig_profile(json!({"device_key_path": "key"}));
        let brace_macro = rig_profile(json! {"device_key_path": "key"});
        let explicitly_disabled = json!({"device_key_path": "key", "mdns_advertise": false});
    "#;
    let compliant_uses = profile_uses(compliant);
    assert_eq!(compliant_uses.len(), 3);
    assert!(compliant_uses.iter().all(|profile| profile.compliant));
}

fn scan_rust_files(
    directory: &Path,
    root: &Path,
    found: &mut usize,
    violations: &mut Vec<String>,
    compliant: fn(&ProfileUse) -> bool,
) {
    for entry in fs::read_dir(directory).expect("read tests directory") {
        let path = entry.expect("read tests directory entry").path();
        if path.is_dir() {
            scan_rust_files(&path, root, found, violations, compliant);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let source = fs::read_to_string(&path).expect("read Rust test source");
            for profile in profile_uses(&source) {
                *found += 1;
                if !compliant(&profile) {
                    let relative = path.strip_prefix(root).unwrap_or(&path);
                    violations.push(format!("{}:{}", relative.display(), profile.line));
                }
            }
        }
    }
}

#[test]
fn daemon_rig_profiles_disable_lan_discovery() {
    prove_scanner_examples();

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut found = 0;
    let mut violations = Vec::new();
    scan_rust_files(&root, &root, &mut found, &mut violations, |profile| {
        profile.compliant
    });

    assert!(
        found > 0,
        "the test profile scan found no device_key_path profiles"
    );
    assert!(
        violations.is_empty(),
        "daemon profile JSON must use rig_profile or explicitly disable mDNS: {}",
        violations.join(", ")
    );
}

#[test]
fn daemon_rig_profiles_use_os_assigned_listen_ports() {
    let planted = r###"
        let fixed = rig_profile(json!({
            "device_key_path": "key",
            "listen_addr": "127.0.0.1:31001"
        }));
        let preselected = rig_profile(json!({
            "device_key_path": "key",
            "listen_addr": format!("127.0.0.1:{port}")
        }));
        let missing = rig_profile(json!({"device_key_path": "key"}));
        let ephemeral = rig_profile(json!({
            "device_key_path": "key", "listen_addr": "127.0.0.1:0"
        }));
        let ipv6 = json! {"device_key_path": "key", "listen_addr": "[::1]:0"};
        let dial_out_only = json!({"device_key_path": "key", "listen_addr": ""});
        // json!({"device_key_path": "key", "listen_addr": "127.0.0.1:99"});
        let example = r##"json!({"device_key_path": "key", "listen_addr": "127.0.0.1:99"})"##;
    "###;
    let profiles = profile_uses(planted);
    assert_eq!(profiles.len(), 6);
    assert!(profiles[..3]
        .iter()
        .all(|profile| !profile.ephemeral_listener));
    assert!(profiles[3..]
        .iter()
        .all(|profile| profile.ephemeral_listener));

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut found = 0;
    let mut violations = Vec::new();
    scan_rust_files(&root, &root, &mut found, &mut violations, |profile| {
        profile.ephemeral_listener
    });
    assert!(
        found > 0,
        "the test profile scan found no device_key_path profiles"
    );
    assert!(
        violations.is_empty(),
        "daemon profile JSON must set listen_addr to an OS-assigned port (port 0) or to \"\" for no listener: {}",
        violations.join(", ")
    );
}

/// The scan above sees only profiles written as `json!` literals. Every rig
/// fixture also passes `rig_listen_address` when the rig starts, so one built
/// any other way still cannot fall back to callosum's default listen address
/// or open a port beyond loopback.
#[test]
fn rig_fixtures_without_an_explicit_loopback_listen_address_are_refused() {
    use crate::common::rig_listen_address;
    use serde_json::json;

    assert_eq!(
        rig_listen_address(&json!({"listen_addr": "127.0.0.1:0"})),
        "127.0.0.1:0"
    );
    assert_eq!(
        rig_listen_address(&json!({"listen_addr": "[::1]:0"})),
        "[::1]:0"
    );
    assert_eq!(rig_listen_address(&json!({"listen_addr": ""})), "");
    for refused in [
        json!({"peers": []}),
        json!({"listen_addr": null}),
        json!({"listen_addr": "0.0.0.0:7841"}),
        json!({"listen_addr": "0.0.0.0:0"}),
        json!({"listen_addr": "127.0.0.1:7841"}),
    ] {
        let result = std::panic::catch_unwind(|| rig_listen_address(&refused).to_owned());
        assert!(result.is_err(), "{refused} must be refused");
    }
}
