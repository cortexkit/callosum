use fed_core::{
    frame::{encode_frame, parse_header, subscription_header, FedFrame, FedHeader, FrameAssembler},
    session::subscriptions_negotiated,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FRAMES: &str = include_str!("../../../test-vectors/fed-subscriptions-v1/frames.json");

fn bytes(value: &Value, key: &str) -> Vec<u8> {
    hex::decode(value[key].as_str().unwrap()).unwrap()
}

fn gate(frame: &FedFrame, case: &Value) -> Result<(), String> {
    if !frame
        .header
        .subscription_direction_allowed(case["direction"] == "origin_to_server")
    {
        return Err("wrong direction".into());
    }
    if let FedHeader::Hello(hello) = &frame.header {
        hello.validate_ranges().map_err(|e| e.to_string())?;
        let peer: Vec<String> = serde_json::from_value(case["peer_features"].clone()).unwrap();
        hello
            .validate_subscription_limit(
                case["serving"] == true && subscriptions_negotiated(&peer, &hello.features),
            )
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn decode(case: &Value, chunks: &[&[u8]]) -> Result<Vec<FedFrame>, String> {
    let cap = case["max_body"].as_u64().unwrap_or(16_777_216) as usize;
    let mut assembler = FrameAssembler::new(cap);
    let mut frames = Vec::new();
    for chunk in chunks {
        frames.extend(assembler.feed(chunk).map_err(|e| e.to_string())?);
    }
    if assembler.in_progress() {
        return Err("truncated frame".into());
    }
    for frame in &frames {
        gate(frame, case)?;
    }
    Ok(frames)
}

#[test]
fn subscription_frames_all_146_vectors() {
    let doc: Value = serde_json::from_str(FRAMES).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 146);
    for case in cases {
        let inner = bytes(case, "inner_hex");
        let result = decode(case, &[&inner]);
        if case["expect"] == "invalid" {
            assert!(
                result.is_err(),
                "{} must be rejected: {result:?}",
                case["id"]
            );
            let chunks: Vec<&[u8]> = inner.chunks(1).collect();
            assert!(decode(case, &chunks).is_err(), "{} bytewise", case["id"]);
            continue;
        }
        let frames = result.unwrap_or_else(|e| panic!("{}: {e}", case["id"]));
        assert_eq!(frames.len(), 1, "{}", case["id"]);
        let expected_header = parse_header(&serde_json::to_vec(&case["header"]).unwrap()).unwrap();
        assert_eq!(frames[0].header, expected_header, "{}", case["id"]);
        assert_eq!(frames[0].body, bytes(case, "body_hex"), "{}", case["id"]);
        // The subscription encoder chooses the same deterministic member order
        // as the independent vectors, including the full decimal maximum ID.
        if case["header"]["type"] != "hello" && case["header"]["type"] != "call_frame" {
            let header = subscription_header(&expected_header).unwrap();
            assert_eq!(
                encode_frame(&header, &frames[0].body).unwrap(),
                inner,
                "{} encode",
                case["id"]
            );
        }
        let range = case["incremental"]["split_at_every_offset"]
            .as_array()
            .unwrap();
        assert_eq!(range[0], 0);
        assert_eq!(range[1], inner.len());
        for split in 0..=inner.len() {
            assert_eq!(
                decode(case, &[&inner[..split], &inner[split..]]).unwrap(),
                frames,
                "{} split {split}",
                case["id"]
            );
        }
    }
}

#[test]
fn subscription_vector_streams_coalesced_and_bytewise() {
    let doc: Value = serde_json::from_str(FRAMES).unwrap();
    for stream in doc["streams"].as_array().unwrap() {
        let expected: Vec<FedFrame> = stream["frames"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| {
                let case = doc["cases"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|case| case["id"] == *id)
                    .unwrap();
                decode(case, &[&bytes(case, "inner_hex")])
                    .unwrap()
                    .remove(0)
            })
            .collect();
        let inner = bytes(stream, "inner_hex");
        for size in [inner.len(), 1] {
            let mut assembler = FrameAssembler::new(16_777_216);
            let mut actual = Vec::new();
            for chunk in inner.chunks(size) {
                actual.extend(assembler.feed(chunk).unwrap());
            }
            assert!(!assembler.in_progress());
            assert_eq!(actual, expected, "{} chunk {size}", stream["id"]);
        }
    }
}

#[test]
fn subscription_vectors_checksums() {
    let manifest = include_str!("../../../test-vectors/fed-subscriptions-v1/SHA256SUMS");
    assert_eq!(
        hex::encode(Sha256::digest(manifest.as_bytes())),
        "db7d26a264f2650fc9930f4c3eb7354126418a39a6908cd3fa70526e2f8a1ceb"
    );
    let files: [(&str, &[u8]); 5] = [
        (
            "README.md",
            include_bytes!("../../../test-vectors/fed-subscriptions-v1/README.md"),
        ),
        ("frames.json", FRAMES.as_bytes()),
        (
            "sessions.json",
            include_bytes!("../../../test-vectors/fed-subscriptions-v1/sessions.json"),
        ),
        (
            "generate.py",
            include_bytes!("../../../test-vectors/fed-subscriptions-v1/generate.py"),
        ),
        (
            "requirements.txt",
            include_bytes!("../../../test-vectors/fed-subscriptions-v1/requirements.txt"),
        ),
    ];
    assert_eq!(manifest.lines().count(), files.len());
    for (name, content) in files {
        let expected = manifest
            .lines()
            .find_map(|line| {
                let (hash, file) = line.split_once("  ").unwrap();
                (file == name).then_some(hash)
            })
            .unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(content)),
            expected,
            "{name} checksum"
        );
    }
}

#[test]
fn subscription_scanner_scopes_grammar_exemptions() {
    let scanner = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/scan-vendored-ids.py");
    // The scanner's self-test tries every exempt grammar value in every other
    // pinned file, so a path exemption cannot silently become a global one.
    // Windows installs the interpreter as `python`, as the fed-module script
    // regressions also assume.
    let python = if cfg!(windows) { "python" } else { "python3" };
    let output = std::process::Command::new(python)
        .arg(scanner)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap_or_else(|error| panic!("repository scanner needs {python}: {error}"));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("all on the live allowlist"));
}
