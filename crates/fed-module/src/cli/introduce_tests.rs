use super::*;
use std::sync::Mutex;

struct FakeOps {
    devices: Value,
    calls: Mutex<Vec<(String, Value)>>,
    refusal: Option<(String, String)>,
}

impl PairOps for FakeOps {
    async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
        if method == crate::DEVICES_READ_OPERATION {
            return Ok(serde_json::json!({"devices": self.devices}));
        }
        self.calls.lock().unwrap().push((method.into(), params));
        match &self.refusal {
            Some(refusal) => Err(refusal.clone()),
            None => Ok(serde_json::json!({"introduction_id": "00", "state": "waiting"})),
        }
    }

    async fn watch(
        &self,
        _window_id: i64,
    ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
        unreachable!("introduce opens no watches")
    }
}

const SERVER: &str = "11111111111111111111111111111111";
const LAPTOP: &str = "22222222222222222222222222222222";

fn ops() -> FakeOps {
    let row = |fingerprint: &str, name: &str, class: &str, tunnel: &str| {
        serde_json::json!({"fingerprint": fingerprint, "name": name, "device_class": class,
            "trust": "verified", "tunnel": tunnel})
    };
    FakeOps {
        devices: serde_json::json!([
            row(SERVER, "server", "computer", "established"),
            row(LAPTOP, "laptop", "computer", "closed:not_running"),
            row(&"3".repeat(32), "Pocket", "phone", "established"),
        ]),
        calls: Mutex::default(),
        refusal: None,
    }
}

#[tokio::test]
async fn introduces_two_paired_computers_and_says_which_one_is_off() {
    let ops = ops();
    let mut output = Vec::new();
    introduce(&ops, ["laptop", SERVER], &mut output)
        .await
        .unwrap();
    assert_eq!(
        *ops.calls.lock().unwrap(),
        [(
            "callosum.introduce".to_owned(),
            serde_json::json!({"left": LAPTOP, "right": SERVER})
        )]
    );
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "Introduced laptop and server to each other. That happens when laptop is connected again, within 30 days.\n"
    );
}

#[tokio::test]
async fn refuses_anything_but_two_paired_computers() {
    for (wanted, message) in [
        (["laptop", "Pocket"], "Pocket isn't a computer"),
        (["laptop", LAPTOP], "two different computers"),
        (["laptop", "mini"], "no paired device matches"),
    ] {
        let ops = ops();
        let error = introduce(&ops, wanted, &mut Vec::new()).await.unwrap_err();
        assert!(error.message.contains(message), "{error}");
        assert!(ops.calls.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_refusal_reaches_the_person() {
    let mut ops = ops();
    ops.refusal = Some((
        "fed_operator_confirmation_refused".into(),
        "You declined. No change was made.".into(),
    ));
    let error = introduce(&ops, ["laptop", "server"], &mut Vec::new())
        .await
        .unwrap_err();
    assert!(error.message.contains("You declined."), "{error}");
}

#[test]
fn a_removed_computer_names_those_that_came_through_it() {
    use super::super::introduced_computers_line;
    assert_eq!(introduced_computers_line(&[]), None);
    assert_eq!(
        introduced_computers_line(&["laptop".into(), "mini".into()]).unwrap(),
        "  Paired here through it, and still paired: laptop, mini. If you no longer trust a computer, unpair it too: ck callosum unpair <name>"
    );
}
