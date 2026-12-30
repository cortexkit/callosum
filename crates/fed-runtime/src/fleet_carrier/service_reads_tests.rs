//! What each computer tells the others about its CortexKit service, and what an app gets to read.

use super::{
    catch_up_tests::{key, Computer, HOME, OTHER_KEY},
    lanes_tests::{until, Guarded},
    status_vectors_tests::Client,
    *,
};
use crate::rdv_control::test_log::CapturedLog;
use subc_protocol::FrameType;

const LIST: &str = "fleet-setting-list/v1";
const LATER: &str = "fleet-setting-later/v9";
const OWN_LINE: &str = "reads.0000000000000000000000000000000a";
const OTHERS_LINE: &str = "reads.0000000000000000000000000000000b";
const THIRDS_LINE: &str = "reads.0000000000000000000000000000000c";
/// The key byte of a computer of the account that isn't paired here.
const NOT_PAIRED: u8 = 3;
/// How long a test waits for something that must not happen. Its clock is simulated.
const LONG: Duration = Duration::from_secs(30 * 60);

fn value(words: &[&str]) -> String {
    json!({ "reads": words }).to_string()
}

fn row(machine: &str, reads: Option<&[&str]>) -> Value {
    match reads {
        Some(reads) => json!({"machine_id": machine, "reads": reads}),
        None => json!({"machine_id": machine}),
    }
}

fn reply(complete: bool, rows: &[Value]) -> Value {
    json!({"complete": complete, "computers": rows})
}

impl Computer {
    /// The service here connects, and says this about itself.
    fn service_says(&self, capabilities: &[&str]) {
        let capabilities: Vec<String> = capabilities.iter().map(|&word| word.into()).collect();
        let reads = Reads::of_service(&capabilities);
        self.fixture.service_reads.send_replace(Some(reads));
    }

    /// The computer reads exactly what the hub has at this key.
    fn has_read(&self, line: &str) -> bool {
        let lines = self.fixture.carrier.lines.lock().unwrap();
        let computer = line.strip_prefix("reads.").unwrap();
        let read = lines.as_ref().map(|lines| lines.reads.revision(computer));
        read == Some(self.line(line).map(|(revision, _)| revision))
    }

    async fn others_line(&self, line: &str, value: &str) {
        self.write_line(line, value);
        until("the line is read", || self.has_read(line)).await;
    }

    async fn computers(&self) -> Value {
        self.fixture.carrier.computers_read().await.unwrap()
    }

    /// Wait until the reply is this one.
    async fn shows(&self, what: &str, expected: Value) {
        let mut last = Value::Null;
        for _ in 0..3000 {
            last = self.computers().await;
            if last == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(last, expected, "{what}");
    }

    fn own_line(&self) -> Option<String> {
        self.line(OWN_LINE).map(|(_, value)| value)
    }
}

/// Compare the generated samples with the published ones, or write them to the file that
/// `WRITE_FLEET_COMPUTERS_VECTORS` names.
#[tokio::test]
async fn fleet_computers_vectors_match_production() {
    let mut computer = Computer::new();
    computer.service_says(&["tool-calls/v1", LIST]);
    computer.list(&[], &[]);
    computer.start();
    until("its own line is on the hub", || computer.has_read(OWN_LINE)).await;
    let mut app = Client::new(&computer.fixture, "direct").await;
    let request = json!({"method": COMPUTERS_READ, "params": {}});
    let own = row(SELF, Some(&[LIST]));
    let mut cases = Vec::new();
    for (name, expected) in [
        ("only_computer", reply(true, std::slice::from_ref(&own))),
        (
            "other_never_said",
            reply(true, &[own.clone(), row(OTHER, None)]),
        ),
        (
            "other_reads_no_list",
            reply(true, &[own.clone(), row(OTHER, Some(&[]))]),
        ),
        (
            "both_read_lists",
            reply(true, &[own.clone(), row(OTHER, Some(&[LIST]))]),
        ),
        (
            "other_with_an_unknown_word",
            reply(true, &[own.clone(), row(OTHER, Some(&[LATER, LIST]))]),
        ),
        (
            "a_computer_not_paired_here",
            reply(false, &[own.clone(), row(OTHER, Some(&[LIST]))]),
        ),
        ("signed_out", reply(false, std::slice::from_ref(&own))),
    ] {
        match name {
            "other_never_said" => computer.list(&[OTHER_KEY], &[]),
            "other_reads_no_list" => computer.others_line(OTHERS_LINE, &value(&[])).await,
            "both_read_lists" => computer.others_line(OTHERS_LINE, &value(&[LIST])).await,
            "other_with_an_unknown_word" => {
                let line = value(&[LATER, LIST]);
                computer.others_line(OTHERS_LINE, &line).await;
            }
            "a_computer_not_paired_here" => {
                computer.others_line(OTHERS_LINE, &value(&[LIST])).await;
                computer.list(&[OTHER_KEY, NOT_PAIRED], &[]);
            }
            "signed_out" => computer.store().record_deleted_account(HOME, 1).unwrap(),
            _ => {}
        }
        let reply = app.reply(&request, FrameType::Response).await;
        assert_eq!(reply, expected, "{name}");
        cases.push(json!({"name":name,"caller":app.caller,"request":request,"reply":reply}));
    }
    let mut params = request.clone();
    params["params"] = json!({"machine_id": SELF});
    cases.push(
        app.refusal("params_not_empty", params, "fed_bad_request")
            .await,
    );
    for params in [json!([]), Value::Null] {
        let request = json!({"method": COMPUTERS_READ, "params": params});
        app.refusal("not published", request, "fed_bad_request")
            .await;
    }
    let mut approvals = Client::new(&computer.fixture, "reserved:cingulate").await;
    cases.push(
        approvals
            .refusal("wrong_caller", request, "fed_not_authorized")
            .await,
    );
    app.module.shutdown().await;
    approvals.module.shutdown().await;
    computer.stop().await;

    let line = computer.own_line().unwrap();
    assert_eq!(line, r#"{"reads":["fleet-setting-list/v1"]}"#);
    let line = json!({"bucket": "fleet-record-results", "key": OWN_LINE, "value": line});
    let generated = json!({"version": "fleet-computers-v1", "cases": cases, "line": line});
    let generated = serde_json::to_string_pretty(&generated).unwrap() + "\n";
    if let Some(output) = std::env::var_os("WRITE_FLEET_COMPUTERS_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/fleet-computers-v1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }
}

#[tokio::test(start_paused = true)]
async fn a_computer_sees_that_the_service_of_another_one_got_newer() {
    let mut here = Computer::new();
    here.service_says(&[LIST]);
    here.list(&[OTHER_KEY], &[]);
    here.start();
    let mut there = Computer::joined(&here, Guarded::default());
    there.start();
    let own = row(SELF, Some(&[LIST]));
    tokio::time::sleep(LONG).await;
    let silent = reply(true, &[own.clone(), row(OTHER, None)]);
    assert_eq!(here.computers().await, silent, "its service isn't there");

    there.service_says(&["tool-calls/v1"]);
    let older = reply(true, &[own.clone(), row(OTHER, Some(&[]))]);
    here.shows("the older service says so", older.clone()).await;
    // Its own row doesn't wait for the hub. The other computer doesn't have this account's list.
    let alone = reply(false, &[row(OTHER, Some(&[]))]);
    assert_eq!(there.computers().await, alone);
    let (written, _) = here.line(OTHERS_LINE).unwrap();
    there.service_says(&["tool-calls/v2"]);
    tokio::time::sleep(LONG).await;
    let still = here.line(OTHERS_LINE).unwrap().0;
    assert_eq!(still, written, "the same words are written once");

    // Outside its account it writes nothing, and what it said before stays.
    there.remove(HOME);
    there.service_says(&[LIST]);
    tokio::time::sleep(LONG).await;
    assert_eq!(here.computers().await, older);
    there.sign_in(HOME);
    let newer = reply(true, &[own, row(OTHER, Some(&[LIST]))]);
    here.shows("the newer service says so", newer).await;
    let (rewritten, _) = here.line(OTHERS_LINE).unwrap();
    tokio::time::sleep(LONG).await;
    assert_eq!(here.line(OTHERS_LINE).unwrap().0, rewritten);

    // Something else at its key is replaced, for example after a step back to an older version.
    for wrong in ["broken", &value(&[])] {
        here.write_line(OTHERS_LINE, wrong);
        until("the line is right again", || {
            here.line(OTHERS_LINE).unwrap().1 == value(&[LIST])
        })
        .await;
    }
    here.stop().await;
    there.stop().await;
}

#[tokio::test(start_paused = true)]
async fn on_another_hub_only_the_computers_that_came_there_have_said_something() {
    let mut computer = Computer::new();
    let signer_key = format!("signers.{SELF}");
    let signer = fingerprint(
        computer
            .device
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes(),
    );
    let signer_value = json!({"signers":[signer]}).to_string();
    computer.service_says(&[LIST]);
    computer.list(&[OTHER_KEY], &[]);
    computer.use_own_hub();
    computer.start();
    computer.others_line(OTHERS_LINE, &value(&[LIST])).await;
    let own = row(SELF, Some(&[LIST]));
    let both = reply(true, &[own.clone(), row(OTHER, Some(&[LIST]))]);
    computer.shows("both have said it", both.clone()).await;
    until("the original hub has its signer list", || {
        computer
            .line(&signer_key)
            .is_some_and(|(_, line)| line == signer_value)
    })
    .await;

    computer.fixture.bucket.entries.lock().unwrap().clear();
    computer.use_others_hub();
    computer
        .shows(
            "the other one hasn't come",
            reply(true, &[own, row(OTHER, None)]),
        )
        .await;
    until("its own line is on this hub, too", || {
        computer.own_line() == Some(value(&[LIST]))
    })
    .await;
    assert!(
        computer.line(&signer_key).is_none(),
        "the previous write was less than a minute ago"
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    until("the new hub also has its signer list", || {
        computer
            .line(&signer_key)
            .is_some_and(|(_, line)| line == signer_value)
    })
    .await;
    let (written, _) = computer.line(&signer_key).unwrap();
    computer.others_line(OTHERS_LINE, &value(&[LIST])).await;
    computer.shows("the other one has come", both).await;
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(
        computer.line(&signer_key).unwrap().0,
        written,
        "unchanged signers are not rewritten"
    );

    let tap = crate::tap_key::fixture::public_key(0x71);
    computer
        .store()
        .local_tap_key_register(&crate::tap_key::fixture::signed(42, 0x71), || 100, || true)
        .unwrap();
    let mut keys = [signer, fingerprint(&tap)];
    keys.sort();
    let with_tap = json!({"signers": keys}).to_string();
    until("the changed book reaches the hub", || {
        computer
            .line(&signer_key)
            .is_some_and(|(revision, line)| revision > written && line == with_tap)
    })
    .await;
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_broken_line_counts_as_nothing_said_and_is_logged_once() {
    let log = CapturedLog::up_to(tracing::Level::WARN);
    let _current = log.start();
    let mut computer = Computer::new();
    computer.service_says(&[LIST]);
    computer.list(&[OTHER_KEY], &[]);
    // It's there before the first reading, and other keys come after it.
    computer.write_line(OTHERS_LINE, r#"{"reads":["fleet-setting-list/v1"] }"#);
    computer.start();
    computer.others_line(THIRDS_LINE, &value(&[LIST])).await;
    until("its own line is on the hub", || {
        computer.own_line() == Some(value(&[LIST]))
    })
    .await;
    let own = row(SELF, Some(&[LIST]));
    let nothing = reply(true, &[own.clone(), row(OTHER, None)]);
    assert_eq!(computer.computers().await, nothing);
    // Broken in another way, and read once more over a new connection.
    computer.others_line(OTHERS_LINE, "[]").await;
    computer.connect(None);
    tokio::time::sleep(LONG).await;
    assert_eq!(computer.computers().await, nothing);
    let warnings = log.text().matches("line about what its CortexKit").count();
    assert_eq!(warnings, 1, "{}", log.text());

    computer.others_line(OTHERS_LINE, &value(&[LIST])).await;
    let both = reply(true, &[own, row(OTHER, Some(&[LIST]))]);
    assert_eq!(computer.computers().await, both);
    computer.stop().await;
}

#[test]
fn only_the_exact_form_of_a_line_is_read() {
    let words = |count: usize| -> Vec<String> {
        let word = |n| format!("fleet-setting{n:0>51}");
        (0..count).map(word).collect()
    };
    let line = |words: &[String]| json!({ "reads": words }).to_string();
    for good in [
        value(&[]),
        value(&[LATER, LIST]),
        line(&words(16)),
        r#"{"reads":["fleet-setting \"\\~"]}"#.into(),
    ] {
        let read = Reads::parse(good.as_bytes()).unwrap();
        assert_eq!(json!(read).to_string(), good);
    }
    let long = format!("fleet-setting{:0>52}", 0);
    for broken in [
        "".into(),
        "null".into(),
        "{}".into(),
        r#"["fleet-setting-list/v1"]"#.into(),
        r#"[["fleet-setting-list/v1"]]"#.into(),
        r#"{"reads":null}"#.into(),
        r#"{"reads":[1]}"#.into(),
        r#"{"reads":["fleet-setting-list/v1"],"more":1}"#.into(),
        r#"{"reads": ["fleet-setting-list/v1"]}"#.into(),
        r#"{"reads":["fleet-setting-list\/v1"]}"#.into(),
        value(&[LIST, LATER]),
        value(&[LIST, LIST]),
        value(&["tool-calls/v1"]),
        value(&["fleet-setting-lüst/v1"]),
        value(&["fleet-setting-list\u{7f}"]),
        value(&[&long]),
        line(&words(17)),
        format!("{}{}", value(&[LIST]), " ".repeat(2048)),
    ] {
        assert_eq!(Reads::parse(broken.as_bytes()), None, "{broken}");
    }
}

#[test]
fn the_services_own_words_always_make_a_line_that_the_others_read() {
    let of = |words: &[String]| json!(Reads::of_service(words))["reads"].clone();
    let mut said: Vec<String> = [
        LIST,
        "tool-calls/v1",
        LATER,
        LIST,
        "a-fleet-setting/v1",
        "fleet-setting-lüst/v1",
        "fleet-setting-list\n",
    ]
    .map(String::from)
    .into();
    said.push(format!("fleet-setting{}", "x".repeat(52)));
    assert_eq!(of(&said), json!([LATER, LIST]));
    assert_eq!(of(&[]), json!([]));

    // More words than a line may have, and words that take more room in it than their length.
    for filler in ["x", "\""] {
        let word = |n: usize| format!("fleet-setting{n:0>2}{}", filler.repeat(49));
        let said: Vec<_> = (0..20).rev().map(word).collect();
        let own = Reads::of_service(&said);
        let line = own.line();
        assert_eq!(Reads::parse(&line).as_ref(), Some(&own));
        let first: Vec<_> = (0..16).map(word).collect();
        assert_eq!(json!(own), json!({ "reads": first }));
    }
}

/// `complete` tells an app that no computer is missing, so every doubt makes it `false`.
#[tokio::test]
async fn the_reply_is_complete_only_with_a_whole_list_from_after_the_last_sign_in() {
    let computer = Computer::new();
    let both = [row(SELF, None), row(OTHER, None)];
    let alone = [row(SELF, None)];
    let expect = |what: &'static str, complete: bool, rows: &[Value]| {
        let (computer, expected) = (&computer, reply(complete, rows));
        async move { assert_eq!(computer.computers().await, expected, "{what}") }
    };
    expect("no list has come", false, &alone).await;
    computer.list(&[OTHER_KEY], &[5]);
    expect("the row of another device can't be read", false, &both).await;
    computer.list(&[OTHER_KEY], &[]);
    expect("the list is whole", true, &both).await;
    computer.list(&[OTHER_KEY], &[5]);
    expect("the next one has a gap", false, &both).await;

    computer.list(&[OTHER_KEY], &[]);
    computer.sign_in(HOME);
    expect("the list is from before this sign-in", false, &both).await;
    computer.list(&[OTHER_KEY], &[]);
    expect("a new one has come", true, &both).await;

    computer.remove(HOME);
    expect("outside its account", false, &alone).await;
    computer.sign_in(HOME);
    computer.list(&[OTHER_KEY], &[]);
    expect("back in the account", true, &both).await;

    let forget = |byte: u8| {
        rusqlite::Connection::open(computer.path())
            .unwrap()
            .execute(
                "DELETE FROM qr_account_devices WHERE peer_pubkey_hex = ?1",
                [key(byte).to_hex()],
            )
            .unwrap()
    };
    assert_eq!(forget(computer.own), 1);
    expect("the list doesn't have this computer", false, &both).await;
}
