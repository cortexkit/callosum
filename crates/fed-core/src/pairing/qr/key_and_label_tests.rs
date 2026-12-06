//! QR decoding refuses a small-order computer key, and display filtering
//! removes the characters `hides_or_disguises_text` names while keeping the
//! rest of the text.

use super::*;
use crate::identity::key_hygiene_tests::ORDER_EIGHT_POINT;
use crate::identity::DeviceKeypair;

#[test]
fn scan_length_check_stops_at_the_first_excess_character() {
    let scan = "é".repeat(MAX_SCAN_CHARACTERS);
    assert_eq!(QrPayload::parse(&scan, 0).err(), Some(QrError::WrongPrefix));
    let scan = format!("{scan}é");
    assert_eq!(QrPayload::parse(&scan, 0).err(), Some(QrError::ScanTooLong));

    let mut inspected = 0;
    let chars = std::iter::repeat_n('é', MAX_SCAN_CHARACTERS * 2).inspect(|_| inspected += 1);
    assert!(scan_exceeds_cap(chars));
    assert_eq!(inspected, MAX_SCAN_CHARACTERS + 1);
}

fn payload_with_key(computer_key: PublicKey) -> QrPayload {
    QrPayload {
        computer_key,
        secret: [0x80; 32],
        expiry_unix: 2_000_000_300,
        name: "Test computer".into(),
        hints: vec!["192.168.1.20:7841".parse().unwrap()],
    }
}

#[test]
fn a_scan_with_a_small_order_computer_key_is_refused() {
    let now = 2_000_000_000;
    for small_order in [[0u8; 32], ORDER_EIGHT_POINT] {
        // The encoder writes whatever key it is given, which is what a
        // hostile or broken QR generator would do.
        let scan = payload_with_key(PublicKey::from_bytes_unchecked(small_order))
            .encode()
            .unwrap();
        assert_eq!(
            QrPayload::parse(&scan, now).err(),
            Some(QrError::SmallOrderKey),
            "scan carrying small-order key {} was accepted",
            hex::encode(small_order)
        );
    }
    assert_eq!(QrError::SmallOrderKey.as_str(), "small_order_key");

    let real = DeviceKeypair::generate().unwrap().public();
    let scan = payload_with_key(real).encode().unwrap();
    let parsed = QrPayload::parse(&scan, now).expect("an ordinary computer key scans");
    assert_eq!(parsed.computer_key, real);
}

#[test]
fn display_safe_strips_every_invisible_or_disguising_character() {
    let hidden = [
        '\u{034f}',  // combining grapheme joiner
        '\u{0600}',  // Arabic number sign
        '\u{0605}',  // Arabic number mark above
        '\u{06dd}',  // Arabic end of ayah
        '\u{070f}',  // Syriac abbreviation mark
        '\u{0890}',  // Arabic pound mark above
        '\u{08e2}',  // Arabic disputed end of ayah
        '\u{115f}',  // Hangul choseong filler
        '\u{1160}',  // Hangul jungseong filler
        '\u{17b4}',  // Khmer vowel inherent AQ
        '\u{180b}',  // Mongolian free variation selector one
        '\u{180f}',  // Mongolian free variation selector four
        '\u{2029}',  // paragraph separator
        '\u{2065}',  // unassigned, default ignorable
        '\u{2800}',  // Braille pattern blank
        '\u{3164}',  // Hangul filler
        '\u{fe00}',  // variation selector 1
        '\u{fe0f}',  // variation selector 16
        '\u{ffa0}',  // halfwidth Hangul filler
        '\u{fff0}',  // unassigned, default ignorable
        '\u{110bd}', // Kaithi number sign
        '\u{13430}', // Egyptian hieroglyph vertical joiner
        '\u{1bca0}', // shorthand format letter overlap
        '\u{1d173}', // musical symbol begin beam
        '\u{e0100}', // variation selector 17
        '\u{e0fff}', // end of the default-ignorable plane-14 block
        // Already filtered before; kept so the set is checked as a whole.
        '\u{0000}',
        '\u{001b}',
        '\u{009f}',
        '\u{00ad}',
        '\u{061c}',
        '\u{180e}',
        '\u{200b}',
        '\u{200d}',
        '\u{2028}',
        '\u{202e}',
        '\u{2060}',
        '\u{2066}',
        '\u{feff}',
        '\u{fffb}',
        '\u{e0001}',
        '\u{e007f}',
    ];
    for c in hidden {
        assert_eq!(
            display_safe(&format!("iPh{c}one")),
            "iPhone",
            "U+{:04X} survived display filtering",
            u32::from(c)
        );
    }

    for visible in [
        "Alex's computer é 😀",
        "Ünïcödé",
        "中文电脑",
        "مرحبا",
        "한국어 맥",
        "👍 thumbs",
        "tab-free plain ASCII 0123456789",
    ] {
        assert_eq!(display_safe(visible), visible, "visible text was altered");
    }
}
