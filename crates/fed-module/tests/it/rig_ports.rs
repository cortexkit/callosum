//! Rigs start callosum with listen port 0, so the operating system picks a
//! free port, and read the real port back from callosum's health report. This
//! checks the read-back port accepts connections both after the first start
//! and after the rig respawns callosum, which binds a new port.

use std::time::Duration;

use serde_json::json;
use tokio::net::TcpStream;

use crate::common::serving_peer::start_serving_peer_rig;

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);

#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn callosum_readback_port_accepts_connections_after_start_and_respawn() {
    let mut rig =
        start_serving_peer_rig(vec![], json!({}), json!({}), SETUP_TIMEOUT, READ_TIMEOUT).await;
    for replacement in [false, true] {
        if replacement {
            rig.respawn(SETUP_TIMEOUT, READ_TIMEOUT).await;
        }
        let settings_path = rig
            .daemon
            .as_ref()
            .unwrap()
            .rig
            .join("config/cortexkit/callosum.jsonc");
        let settings: serde_json::Value =
            serde_json::from_slice(&std::fs::read(settings_path).unwrap()).unwrap();
        assert_eq!(settings["network"]["listen_address"], "127.0.0.1:0");
        let address: std::net::SocketAddr = rig.listen_addr.parse().unwrap();
        assert_ne!(
            address.port(),
            0,
            "readback must not return the setting's zero port"
        );
        assert!(
            matches!(
                tokio::time::timeout(SETUP_TIMEOUT, TcpStream::connect(address)).await,
                Ok(Ok(_))
            ),
            "health readback must reach callosum's listener: {address} (replacement={replacement})"
        );
    }
}
