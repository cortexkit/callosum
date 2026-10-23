//! SUBC's framed-body-v1 corpus (vendored as `test-vectors/framed-body-v1/`)
//! against fed-core's frame codec: the framed `call` header parses with
//! `framed: true`, and its body is the framed management body unchanged.

use fed_core::frame::{parse_header, CallSurface, FedHeader, FrameAssembler, HeaderError};
use sha2::{Digest, Sha256};

macro_rules! vector {
    ($name:literal) => {
        include_bytes!(concat!("../../../../test-vectors/framed-body-v1/", $name)).as_slice()
    };
}

const FED_CALL: &[u8] = vector!("fed-call.bin");
const FED_CALL_HEADER: &[u8] = vector!("fed-call-header.json");
const SMALL: &[u8] = vector!("small.bin");

/// The header file's exact bytes, without the generator's final newline.
fn header_json() -> &'static [u8] {
    FED_CALL_HEADER
        .strip_suffix(b"\n")
        .expect("fed-call-header.json ends with a newline")
}

#[test]
fn fed_call_header_parses_as_a_framed_management_call() {
    let header = parse_header(header_json()).unwrap();
    let FedHeader::Call {
        effect,
        module,
        surface,
        mutating,
        deadline_ms,
        framed,
        ..
    } = header
    else {
        panic!("a call header expected, got {header:?}");
    };
    assert_eq!(effect.incarnation, "00000000-0000-4000-8000-000000000000");
    assert_eq!(effect.seq, 1);
    assert_eq!(module, "upload");
    assert_eq!(surface, CallSurface::Management);
    assert_eq!(mutating, None);
    assert_eq!(deadline_ms, 300_000);
    assert!(framed);
}

#[test]
fn fed_call_bin_assembles_to_the_header_and_the_small_framed_body() {
    // The outer fed-frame lengths are little-endian; the framed body's own
    // head length inside it is big-endian and is not the frame codec's concern.
    for chunk in [FED_CALL.len(), 1] {
        let mut assembler = FrameAssembler::new(16_777_216);
        let mut frames = Vec::new();
        for piece in FED_CALL.chunks(chunk) {
            frames.extend(assembler.feed(piece).unwrap());
        }
        assert!(!assembler.in_progress());
        assert_eq!(frames.len(), 1, "chunk {chunk}");
        assert_eq!(frames[0].header, parse_header(header_json()).unwrap());
        assert_eq!(frames[0].body, SMALL, "chunk {chunk}");
    }
}

#[test]
fn framed_is_an_optional_boolean() {
    let mut header: serde_json::Value = serde_json::from_slice(header_json()).unwrap();
    header["framed"] = false.into();
    let parsed = parse_header(&serde_json::to_vec(&header).unwrap()).unwrap();
    assert!(matches!(parsed, FedHeader::Call { framed: false, .. }));

    header.as_object_mut().unwrap().remove("framed");
    let parsed = parse_header(&serde_json::to_vec(&header).unwrap()).unwrap();
    assert!(matches!(parsed, FedHeader::Call { framed: false, .. }));

    // A known field with the wrong type is a header-schema violation, never
    // a value to coerce (fed-wire §5.0).
    for wrong in [
        serde_json::json!("true"),
        serde_json::json!(1),
        serde_json::Value::Null,
    ] {
        header["framed"] = wrong.clone();
        assert_eq!(
            parse_header(&serde_json::to_vec(&header).unwrap()),
            Err(HeaderError::FieldType { field: "framed" }),
            "{wrong}"
        );
    }
}

#[test]
fn framed_body_vectors_match_their_checksums() {
    let sums = std::str::from_utf8(vector!("SHA256SUMS")).unwrap();
    // The digest SUBC published for its SHA256SUMS file.
    assert_eq!(
        hex::encode(Sha256::digest(sums.as_bytes())),
        "25ee34f5bebaa9d52a954d287c079bc68130355a9f85f16e3ea9b6f7f3914d36"
    );
    let files: [(&str, &[u8]); 22] = [
        ("README.md", vector!("README.md")),
        ("array-head.bin", vector!("array-head.bin")),
        ("cases.json", vector!("cases.json")),
        ("empty-head.bin", vector!("empty-head.bin")),
        ("empty-payload.bin", vector!("empty-payload.bin")),
        ("fed-call-header.json", FED_CALL_HEADER),
        ("fed-call.bin", FED_CALL),
        ("generate.py", vector!("generate.py")),
        ("manifest-declared.json", vector!("manifest-declared.json")),
        (
            "manifest-max-payload.json",
            vector!("manifest-max-payload.json"),
        ),
        (
            "manifest-over-max-payload.json",
            vector!("manifest-over-max-payload.json"),
        ),
        (
            "manifest-unknown-operation.json",
            vector!("manifest-unknown-operation.json"),
        ),
        (
            "manifest-watch-payload.json",
            vector!("manifest-watch-payload.json"),
        ),
        (
            "manifest-zero-payload-limit.json",
            vector!("manifest-zero-payload-limit.json"),
        ),
        ("max-head.bin", vector!("max-head.bin")),
        ("non-json.bin", vector!("non-json.bin")),
        ("opaque-payload.bin", vector!("opaque-payload.bin")),
        ("oversized-head.bin", vector!("oversized-head.bin")),
        ("requirements.txt", vector!("requirements.txt")),
        ("short-body.bin", vector!("short-body.bin")),
        ("small.bin", SMALL),
        ("truncated-head.bin", vector!("truncated-head.bin")),
    ];
    assert_eq!(sums.lines().count(), files.len());
    for (name, content) in files {
        let expected = sums
            .lines()
            .find_map(|line| {
                let (hash, file) = line.split_once("  ").unwrap();
                (file == name).then_some(hash)
            })
            .unwrap_or_else(|| panic!("{name} is not in SHA256SUMS"));
        assert_eq!(
            hex::encode(Sha256::digest(content)),
            expected,
            "{name} checksum"
        );
    }
}
