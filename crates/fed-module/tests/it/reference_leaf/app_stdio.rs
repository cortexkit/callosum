//! The paired app that other teams' tests drive over stdin and stdout, against
//! a real daemon.

use std::{sync::Arc, time::Duration};

use cortexkit_fed_client::ClientStore;
use fed_app_stdio::Device;
use fed_core::identity::DeviceKeypair;
use serde_json::{json, Value};
use tokio::{
    io::{
        duplex, split, AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadHalf,
        WriteHalf,
    },
    time::timeout,
};

use super::{wait_until, Probe, MODULE, WAIT};
use crate::{
    common::{
        ckdev_binary,
        forwarded_provider::{wait_pinned, Driver, ProviderLink},
        modeflip,
    },
    remote_pairing::start_computer_with_modules,
};
use subc_protocol::manifest::ExecutionMode;

struct App {
    input: WriteHalf<DuplexStream>,
    output: Lines<BufReader<ReadHalf<DuplexStream>>>,
}

impl App {
    async fn send(&mut self, request: Value) {
        let line = format!("{request}\n");
        self.input.write_all(line.as_bytes()).await.unwrap();
    }

    async fn next(&mut self) -> Value {
        let line = timeout(WAIT + Duration::from_secs(5), self.output.next_line())
            .await
            .expect("the app gave no answer")
            .unwrap()
            .expect("the app's output ended");
        serde_json::from_str(&line).unwrap()
    }

    async fn ask(&mut self, request: Value) -> Value {
        self.send(request).await;
        self.next().await
    }
}

fn call(id: &str, module: &str, method: &str, params: Value) -> Value {
    json!({"id": id, "op": "call", "module": module, "method": method, "params": params})
}

#[tokio::test]
#[ignore = "requires a sibling daemon with test-support and loopback federation listeners"]
async fn stdio_app_reads_changes_and_watches_over_a_real_daemon() {
    let binary = ckdev_binary(std::path::PathBuf::from(
        std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON").expect(
            "set CALLOSUM_OPERATOR_TEST_DAEMON to ck-subc-under-test built with --features test-support",
        ),
    ));
    let computer = DeviceKeypair::generate().unwrap();
    let key = DeviceKeypair::generate().unwrap();
    let probe = Arc::new(Probe::default());
    let provider = ProviderLink::start(MODULE, Driver::Leaf(Arc::clone(&probe))).await;
    let tool = modeflip::Registration::prepare(ExecutionMode::Mutating, false, None).await;
    let (daemon, _store, address) = start_computer_with_modules(
        &binary,
        &computer,
        key.public(),
        "",
        |settings| {
            settings["peers"][0]["expose_profile"] = json!("desktop");
            settings["expose_profiles"]["desktop"] = json!({"expose":[
                {"module":MODULE,"operation":"read"},
                {"module":MODULE,"operation":"change"},
                {"module":MODULE,"operation":"watch"},
                {"module":"modeflip","tool":"write"}
            ]});
        },
        json!({ (MODULE): provider.module_config(), "modeflip": tool.module_config() }),
    )
    .await;
    wait_pinned(&daemon.connection_file, MODULE, None, WAIT).await;
    tool.wait_ready(&daemon.connection_file, WAIT).await;

    let device = Arc::new(Device::new(key));
    device.store().pin_peer(computer.public()).unwrap();
    device.connect(computer.public(), vec![address]).unwrap();
    let (ours, theirs) = duplex(1 << 16);
    let (reader, writer) = split(theirs);
    let (output, input) = split(ours);
    let running = tokio::spawn(fed_app_stdio::run(device, reader, writer));
    let mut app = App {
        input,
        output: BufReader::new(output).lines(),
    };

    // The first request goes out before there is a connection or a catalog.
    assert_eq!(
        app.ask(call("read", MODULE, "read", json!({}))).await,
        json!({"id":"read","ok":{"reply":{"daemon":"target"}}})
    );
    let answer = app.ask(json!({"id":"catalog","op":"catalog"})).await;
    let modules = answer["ok"]["modules"].as_array().unwrap();
    let module = |name: &str| {
        modules
            .iter()
            .find(|module| module["module"] == name)
            .unwrap_or_else(|| panic!("{name} isn't in the catalog: {answer}"))
    };
    assert_eq!(
        module(MODULE)["operations"],
        json!([
            {"name":"change","kind":"change","watch":false},
            {"name":"read","kind":"read","watch":false},
            {"name":"watch","kind":"read","watch":true},
        ])
    );
    assert_eq!(
        module("modeflip")["tools"],
        json!([{"name":"write","kind":"change"}])
    );

    assert_eq!(
        app.ask(call("change", MODULE, "change", json!({"to":"blue"})))
            .await,
        json!({"id":"change","ok":{"reply":{"changed":{"to":"blue"}}}})
    );
    assert_eq!(
        app.ask(call("refused", MODULE, "change", json!({"refuse":true})))
            .await,
        json!({"id":"refused","error":{"code":"example_refused",
            "message":"the example module refused","detail":{"why":"asked to"},"ran":"yes"}})
    );
    // The tool answers with text that isn't JSON. It ran all the same, once.
    let answer = app.ask(call("tool", "modeflip", "write", json!({}))).await;
    assert_eq!(answer["error"]["code"], "reply_not_json", "{answer}");
    assert_eq!(answer["error"]["ran"], "yes", "{answer}");
    assert_eq!(tool.journal.counts(), (1, 1));
    // Not in the catalog, so it counts as a change; the computer refuses it.
    let answer = app.ask(call("hidden", MODULE, "hidden", json!({}))).await;
    assert_eq!(answer["error"]["ran"], "no", "{answer}");

    let watch =
        |id: &str| json!({"id":id,"op":"watch","module":MODULE,"method":"watch","params":{}});
    let notice = |id: &str| json!({"id":id,"event":{"notice":{"event":"daemon-watch"}}});
    assert_eq!(app.ask(watch("first")).await, notice("first"));
    assert_eq!(app.ask(watch("second")).await, notice("second"));
    app.send(json!({"id":"end","op":"unwatch","watch":"first"}))
        .await;
    let mut ended = [app.next().await, app.next().await];
    ended.sort_by_key(|line| line["id"].to_string());
    assert_eq!(
        ended,
        [
            json!({"id":"end","ok":{}}),
            json!({"id":"first","ok":{"ended":"unsubscribed"}})
        ]
    );

    // The end of the input ends the other watch at the module too.
    app.input.shutdown().await.unwrap();
    assert_eq!(
        app.next().await,
        json!({"id":"second","ok":{"ended":"unsubscribed"}})
    );
    assert!(timeout(WAIT, app.output.next_line())
        .await
        .expect("the app didn't end")
        .unwrap()
        .is_none());
    timeout(WAIT, running).await.unwrap().unwrap().unwrap();
    wait_until("both watches cancelled at the module", || {
        probe.cancelled() == 2
    })
    .await;
}
