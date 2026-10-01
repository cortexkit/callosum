//! The rigs' loopback port reservation must not hand out a port that some
//! other process still listens on.

#![cfg(unix)]

use std::{net::Ipv4Addr, process::Child};

use tokio::net::TcpStream;

use crate::common::reserve_port_with;

/// Kills the child holding the leaked socket even when an assertion fails,
/// so the port does not stay held after the test.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Reproduces the race on purpose: the first reservation socket is made
/// inheritable and a child process is spawned while it is open, as happens
/// when another test thread spawns a process between the socket's creation
/// and its close-on-exec flag being set. The child keeps that port listening
/// after the reservation drops it, so the port must not be returned.
#[tokio::test]
async fn reserve_port_skips_a_port_a_child_process_still_listens_on() {
    let mut leaked: Option<(u16, KillOnDrop)> = None;
    let port = reserve_port_with(|listener| {
        if leaked.is_some() {
            return;
        }
        socket2::SockRef::from(listener)
            .set_cloexec(false)
            .expect("clear close-on-exec on the reservation socket");
        let child = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("spawn a child that inherits the reservation socket");
        leaked = Some((listener.local_addr().unwrap().port(), KillOnDrop(child)));
    })
    .await;
    let (leaked_port, _child) = leaked.expect("the first reservation was handed to a child");

    // Without this the test could pass because the simulated leak did nothing.
    assert!(
        TcpStream::connect((Ipv4Addr::LOCALHOST, leaked_port))
            .await
            .is_ok(),
        "the child should still be listening on the leaked port {leaked_port}"
    );
    assert_ne!(
        port, leaked_port,
        "reserve_port returned a port another process still listens on"
    );
}
