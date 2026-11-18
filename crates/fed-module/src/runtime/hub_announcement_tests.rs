use super::*;

#[tokio::test]
async fn emitted_hello_hub_is_computer_only_and_failed_identity_reads_keep_the_announced_pin() {
    struct Restarting;
    #[async_trait::async_trait]
    impl crate::subc::LocalManagementCall for Restarting {
        async fn call_management(
            &self,
            _: &str,
            _: Vec<u8>,
            _: Duration,
        ) -> Result<Vec<u8>, String> {
            Err("ckbus is restarting".into())
        }
    }
    for class in [
        None,
        Some(DeviceClass::Phone),
        Some(DeviceClass::Sim),
        Some(DeviceClass::App),
        Some(DeviceClass::Computer),
    ] {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node(
            &format!("emit-hub-{class:?}"),
            Some(ID_LOCAL),
            &[(remote.public(), None)],
        );
        if let Some(class) = class {
            node.set_class(remote.public(), class);
        }
        let own = node.keypair.public().fingerprint();
        node.shared.store.hub_set(Some(&own), &own, None).unwrap();
        node.shared
            .store
            .hub_update_local_pin(
                &own,
                Some(fed_core::frame::HubPin {
                    spki_sha256: "ab".repeat(32),
                    leaf_port: 7422,
                }),
            )
            .unwrap();
        assert!(refresh_hub_identity(&node.shared, &Restarting)
            .await
            .is_err());
        let manager = node.manager_for(remote.public());
        let announce = manager
            .preparation_context()
            .local_announcement()
            .await
            .unwrap();
        if class == Some(DeviceClass::Computer) {
            assert_eq!(announce.hub, node.shared.store.hub_read().unwrap());
            assert!(announce.hub.unwrap().pin.is_some());
            node.shared
                .store
                .hub_set(Some(&remote.public().fingerprint()), &own, None)
                .unwrap();
            node.shared
                .store
                .hub_update_local_pin(
                    &remote.public().fingerprint(),
                    Some(fed_core::frame::HubPin {
                        spki_sha256: "cd".repeat(32),
                        leaf_port: 7422,
                    }),
                )
                .unwrap();
            assert!(
                manager
                    .preparation_context()
                    .local_announcement()
                    .await
                    .unwrap()
                    .hub
                    .unwrap()
                    .pin
                    .is_none(),
                "a computer never vouches for another hub's pin"
            );
        } else {
            assert!(
                announce.hub.is_none(),
                "noncomputer class {class:?} must not receive hub state"
            );
        }
        drop(manager);
        node.stop();
    }
}
