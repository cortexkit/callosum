use super::source_scan::{production_text, strip_comments};
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().unwrap() != "tests" {
                rust_files(&path, files);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("_tests.rs")
        {
            files.push(path);
        }
    }
}

fn function(source: &str, name: &str) -> String {
    let start = source.find(&format!("fn {name}(")).unwrap();
    let (chars, literal) = strip_comments(&source[start..]);
    let mut depth = 0;
    let mut opened = false;
    for (index, ch) in chars.iter().enumerate() {
        if literal[index] {
            continue;
        }
        match ch {
            '{' => {
                depth += 1;
                opened = true;
            }
            '}' => {
                depth -= 1;
                if opened && depth == 0 {
                    return chars[..=index].iter().collect();
                }
            }
            _ => {}
        }
    }
    panic!("unterminated function {name}")
}

fn compact(source: &str) -> String {
    source.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn self_harness_has_one_constructor_and_peer_routes_cannot_build_it() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let mut files = Vec::new();
    // Out-of-line test modules are included by their parents under cfg(test).
    rust_files(&root.join("fed-core/src"), &mut files);
    for sources in fed_base::source_scan_context::program_source_dirs() {
        rust_files(&sources, &mut files);
    }
    let mut constructors = Vec::new();
    for path in files {
        let text = production_text(&std::fs::read_to_string(&path).unwrap());
        for (at, _) in text.match_indices("callosum-self") {
            assert!(
                path.ends_with("fed-runtime/src/subc.rs"),
                "extra self harness in {}",
                path.display()
            );
            let own = function(&text, "own_key_bind_identity");
            let start = text.find(&own).unwrap();
            assert!(
                (start..start + own.len()).contains(&at),
                "self harness outside its constructor"
            );
            constructors.push(path.clone());
        }
    }
    assert_eq!(
        constructors.len(),
        1,
        "one self-harness constructor is required"
    );
    let subc =
        production_text(&std::fs::read_to_string(root.join("fed-runtime/src/subc.rs")).unwrap());
    assert!(compact(&function(&subc, "own_key_bind_identity")).contains(
        "BindIdentity::new(\"callosum-self\".to_string(),\"callosum-own-key-record\".to_string(),)"
    ));
    let reads = function(
        &subc[subc
            .find("impl LocalManagementCall for ConsumerDispatchShared")
            .unwrap()..],
        "call_management_with_error",
    );
    let legacy = function(
        &subc[subc
            .find("impl LocalManagementCall for ConsumerDispatchShared")
            .unwrap()..],
        "call_management",
    );
    assert!(
        compact(&legacy).contains("self.call_management_with_error(module_id,body,deadline).await")
    );
    let watch = function(
        &subc[subc
            .find("impl LocalVaultWatch for ConsumerDispatchShared")
            .unwrap()..],
        "subscribe_own_key_watch",
    );
    assert!(compact(&reads).contains("letidentity=own_key_bind_identity();"));
    assert!(compact(&watch).contains("own_key_bind_identity(),"));
    for body in [&reads, &watch, &legacy] {
        assert!(
            !body.contains("\"fed\"")
                && !body.contains("BindIdentity::")
                && !body.contains(".harness"),
            "own vault routes must use only the self-bind constructor, never a bare fed harness"
        );
    }
    let runtime = production_text(
        &std::fs::read_to_string(root.join("fed-runtime/src/runtime/peer_session.rs")).unwrap(),
    );
    assert_eq!(compact(&function(&runtime, "stamped_peer_harness")), "fnstamped_peer_harness(peer:&Peer,entry:Option<&RosterEntry>)->String{device_class_harness(entry.and_then(|entry|entry.device_class),&peer.public_key)}");
    assert_eq!(compact(&function(&runtime, "device_class_harness")), "fndevice_class_harness(class:Option<DeviceClass>,key:&PublicKey)->String{let(class,fingerprint)=device_class_identity(class,key);format!(\"fed-{class}:{fingerprint}\")}");
    let peer = compact(&function(&runtime, "peer_bind_identity"));
    assert!(peer.contains("stamped_peer_harness(&peer,admission.roster_entry().as_ref()),"));
    assert!(!peer.contains("own_key_bind_identity") && !peer.contains(".harness"));
}
