use std::{process::Stdio, time::Duration};

use subc_protocol::{Flags, Frame, FrameType, ModuleHelloAckBody, Priority, PROTOCOL_VERSION};
use subc_transport::{connection_file as file, read_frame, write_frame};
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command, time::timeout};

async fn run_registration_close(goodbye: bool) -> std::process::Output {
    let root = crate::common::TempDir::new("registration-exit");
    let connection_path = root.join("connection.json");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let key = [7; file::MIN_KEY_LEN];
    let daemon_id = [0; file::DAEMON_ID_LEN];
    file::write_atomic(
        &connection_path,
        &file::ConnectionInfo {
            schema: file::SCHEMA_VERSION,
            wire_version: Some(PROTOCOL_VERSION),
            endpoints: vec![file::Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: key.to_vec(),
            daemon_id,
            pid: std::process::id(),
            daemon_ver: "0.39.0".into(),
        },
    )
    .unwrap();
    let child = Command::new(crate::common::ckdev_binary(std::path::Path::new(env!(
        "CARGO_BIN_EXE_ck-callosum"
    ))))
    .arg("--subc")
    .arg(connection_path)
    .env("HOME", &root.path)
    .env("XDG_CONFIG_HOME", &root.path)
    .env_remove("SUBC_MODULE_ID")
    .env_remove("SUBC_LAUNCH_NONCE")
    .env_remove("SUBC_LAUNCH_NONCE_FD")
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .kill_on_drop(true)
    .spawn()
    .unwrap();
    timeout(Duration::from_secs(30), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        subc_transport::authenticate_server(
            &mut stream,
            &key,
            &daemon_id,
            "test",
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        let hello = read_frame(&mut stream).await.unwrap().unwrap();
        assert_eq!(hello.header.ty, FrameType::Hello);
        let ack = ModuleHelloAckBody {
            negotiated_ver: PROTOCOL_VERSION,
            subc_ops: Vec::new(),
            subc_capabilities: vec!["config.gate".into()],
            storage: None,
            machine_id: None,
            resume_token: None,
        };
        let flags = Flags::new(false, Priority::Interactive, false);
        let ack = Frame::build(
            FrameType::HelloAck,
            flags,
            0,
            0,
            hello.header.corr,
            serde_json::to_vec(&ack).unwrap(),
        )
        .unwrap();
        write_frame(&mut stream, &ack).await.unwrap();
        // Hold startup in its first settings delivery; this is a real process
        // exit without needing to start the store, vault, or a full daemon.
        let config = read_frame(&mut stream).await.unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&config.body).unwrap()["op"],
            "config.declare"
        );
        if goodbye {
            let end = Frame::build(FrameType::Goodbye, flags, 0, 0, 0, Vec::new()).unwrap();
            write_frame(&mut stream, &end).await.unwrap();
        }
        stream.shutdown().await.unwrap();
        child.wait_with_output().await.unwrap()
    })
    .await
    .expect("registered child did not exit after daemon close")
}

#[tokio::test]
async fn daemon_eof_is_failure_but_goodbye_is_success() {
    let goodbye = run_registration_close(true).await;
    assert!(goodbye.status.success(), "{goodbye:?}");
    let lost = run_registration_close(false).await;
    assert_eq!(lost.status.code(), Some(1), "{lost:?}");
}
