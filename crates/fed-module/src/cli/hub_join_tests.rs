use super::*;
use std::sync::Mutex;

const STUDIO: &str = "02d449a31fbb267c8f352e9968a79e3e";
const OWN: &str = "33333333333333333333333333333333";

/// What the service's `ck hub join --stream --yes-if-empty` printed, recorded
/// there with "Studio" as the other computer.
macro_rules! recording {
    ($name:literal) => {
        include_str!(concat!(
            "../../tests/fixtures/ck-hub-join-stream-v1/",
            $name,
            ".jsonl"
        ))
    };
}

/// Both computers of a pairing, each with its own hub until `settles_after`
/// reads of the inventory. From then on `settled` is what the inventory says.
struct Pair {
    recording: Option<&'static str>,
    keeps_running: bool,
    settles_after: Option<usize>,
    settled: Value,
    reads: Mutex<usize>,
    held: Mutex<Option<mpsc::Sender<Value>>>,
}

impl Pair {
    fn new(recording: Option<&'static str>) -> Self {
        Self {
            recording,
            keeps_running: false,
            settles_after: None,
            settled: inventory(false),
            reads: Mutex::new(0),
            held: Mutex::new(None),
        }
    }
}

fn inventory(conflict: bool) -> Value {
    let mut studio = serde_json::json!({
        "fingerprint": STUDIO, "name": "Studio", "tunnel": "established",
        "device_class": "computer", "trust": "verified",
    });
    if conflict {
        studio["hub_conflict"] = serde_json::json!({"their_hub_fingerprint": STUDIO});
    }
    serde_json::json!({
        "hub": {"fingerprint": OWN},
        "self": {"fingerprint": OWN, "account_name": "Laptop"},
        "devices": [studio],
    })
}

impl PairOps for Pair {
    async fn call(&self, method: &str, _params: Value) -> Result<Value, (String, String)> {
        assert_eq!(method, "callosum.devices_read");
        let mut reads = self.reads.lock().unwrap();
        *reads += 1;
        Ok(if self.settles_after.is_none_or(|after| *reads <= after) {
            inventory(true)
        } else {
            self.settled.clone()
        })
    }

    async fn watch(&self, _window_id: i64) -> Result<mpsc::Receiver<Value>, (String, String)> {
        unreachable!("the pairing is over")
    }

    async fn join(&self, fingerprint: &str) -> Option<mpsc::Receiver<Value>> {
        assert_eq!(fingerprint, STUDIO);
        let recording = self.recording?;
        let (sender, receiver) = mpsc::channel(32);
        for line in recording.lines() {
            sender
                .try_send(serde_json::from_str(line).unwrap())
                .unwrap();
        }
        if self.keeps_running {
            *self.held.lock().unwrap() = Some(sender);
        }
        Some(receiver)
    }
}

async fn settled(pair: &Pair, interrupted: impl Future<Output = ()>) -> String {
    let mut output = Vec::new();
    settle(
        pair,
        "Studio",
        STUDIO,
        &inventory(true),
        interrupted,
        &mut output,
    )
    .await
    .unwrap();
    String::from_utf8(output).unwrap()
}

fn choice() -> String {
    format!("\nEach of the two computers is a main computer of its own. Keep one of them, so that what your computers share reaches both.\nTo switch this computer, run: ck hub join {STUDIO}\nTo keep this computer's choice, run on Studio: ck hub join {OWN}\n")
}

#[tokio::test(start_paused = true)]
async fn hub_join_after_a_pairing_says_what_the_service_did() {
    let goes_on = format!("Joining goes on by itself. `ck hub join {STUDIO}` shows how it went.\n");
    for (recording, expected) in [
        (
            recording!("empty-yes"),
            "Waiting for Studio to join this computer.\nChoosing Studio as the main computer.\nConnecting to Studio.\nFinding out what comes along.\nStudio is the main computer now. Your computers share their projects and Fonsos.\n".to_owned(),
        ),
        (
            recording!("both-empty-stays"),
            "Waiting for Studio to join this computer.\nThis computer is the main computer.\n".to_owned(),
        ),
        (
            recording!("continues"),
            format!("Finding out what comes along.\nBringing this computer together with your other computers.\nThis takes longer than usual. {goes_on}"),
        ),
        (
            recording!("not-now-after-report"),
            format!("Choosing Studio as the main computer. Connected Devices asks on this computer: \"Verify it's you\".\nConnecting to Studio.\nFinding out what comes along.\nThis computer uses the other main computer already. Its own projects and Fonsos wait until you join.\nTo go on, run: ck hub join {STUDIO}\n"),
        ),
        (
            recording!("other-computer-silent"),
            format!("Waiting for Studio to say which main computer it uses.\nStudio hasn't said yet which main computer it uses.\n{}", choice()),
        ),
    ] {
        assert_eq!(settled(&Pair::new(Some(recording)), std::future::pending()).await, expected);
    }
}

/// This computer has something of its own, so only the other one can join
/// without a question. If it doesn't, the person reads both commands.
#[tokio::test(start_paused = true)]
async fn hub_join_waits_for_an_empty_computer_before_it_leaves_the_choice_to_the_person() {
    let mut pair = Pair::new(Some(recording!("stdin-closed")));
    let checking = "Checking whether Studio joins this computer…\n";
    assert_eq!(
        settled(&pair, std::future::pending()).await,
        format!("{checking}{}", choice())
    );
    assert!(*pair.reads.lock().unwrap() > 15);

    pair.reads = Mutex::new(0);
    pair.settles_after = Some(3);
    assert_eq!(
        settled(&pair, std::future::pending()).await,
        format!("{checking}Studio uses this computer as its main computer now. If Studio asks what comes along, answer there.\n")
    );
}

/// The conflict between the two computers can also end without the other one
/// joining this one.
#[tokio::test(start_paused = true)]
async fn hub_join_calls_this_computer_the_main_one_only_if_the_inventory_says_so() {
    let mut joined_the_other = inventory(false);
    joined_the_other["hub"]["fingerprint"] = STUDIO.into();
    let mut unpaired = inventory(false);
    unpaired["devices"] = serde_json::json!([]);
    let mut removed = inventory(false);
    removed["devices"][0]["trust"] = "tombstoned".into();
    let mut a_third_one = inventory(false);
    a_third_one["hub"]["fingerprint"] = "44444444444444444444444444444444".into();
    let mut nothing_known = inventory(false);
    nothing_known["hub"] = Value::Null;
    let main = "Studio is the main computer now.\n".to_owned();
    for (name, settled_inventory, expected) in [
        ("this one joined the other", joined_the_other, main),
        ("unpaired", unpaired, choice()),
        ("removed from the account", removed, choice()),
        ("a third computer", a_third_one, choice()),
        ("no main computer", nothing_known, choice()),
    ] {
        let mut pair = Pair::new(Some(recording!("stdin-closed")));
        pair.settles_after = Some(0);
        pair.settled = settled_inventory;
        assert_eq!(
            settled(&pair, std::future::pending()).await,
            format!("Checking whether Studio joins this computer…\n{expected}"),
            "{name}"
        );
    }
}

/// Without a `ck`, or with an older one that prints nothing.
#[tokio::test(start_paused = true)]
async fn hub_join_leaves_the_choice_to_the_person_without_a_service_that_can_do_it() {
    for recording in [None, Some("")] {
        assert_eq!(
            settled(&Pair::new(recording), std::future::pending()).await,
            choice()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn hub_join_says_after_ctrl_c_whether_the_join_goes_on() {
    let confirmed = r#"{"type":"phase","phase":"joining","text":"Joining."}"#;
    let started = r#"{"type":"phase","phase":"connecting","text":"Connecting to Studio."}"#;
    for (recording, expected) in [
        (
            confirmed,
            format!(
                "Joining.\nJoining goes on by itself. `ck hub join {STUDIO}` shows how it went.\n"
            ),
        ),
        (started, format!("Connecting to Studio.\n{}", choice())),
    ] {
        let mut pair = Pair::new(Some(recording));
        // The join doesn't end by itself, so only the time limit ends the wait.
        pair.keeps_running = true;
        let ctrl_c = tokio::time::sleep(Duration::from_secs(1));
        assert_eq!(settled(&pair, ctrl_c).await, expected);
    }
}

#[test]
fn hub_join_takes_the_ck_of_this_installation() {
    let dir = crate::store::TestDir::new("installed-ck");
    let name = format!("ck{}", std::env::consts::EXE_SUFFIX);
    assert_eq!(installed_ck(&dir), None);
    for folder in ["bin", "cmd"] {
        // A folder of that name isn't the program.
        std::fs::create_dir_all(dir.join(folder).join(&name)).unwrap();
        assert_eq!(installed_ck(&dir), None);
        std::fs::remove_dir(dir.join(folder).join(&name)).unwrap();
    }
    for folder in ["bin", "cmd"] {
        let path = dir.join(folder).join(&name);
        std::fs::write(&path, "").unwrap();
        assert_eq!(installed_ck(&dir), Some(path));
    }
}
