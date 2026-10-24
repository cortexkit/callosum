
    #[cfg(test)]
    use super::*;
    #[cfg(test)]
    use crate::roster::{DeviceClass, LocalTrust, OrgMembership, Provenance};
    #[cfg(test)]

    fn key(byte: u8) -> PublicKey {
        PublicKey::from_hex(&hex::encode([byte; 32])).unwrap()
    }
    #[cfg(test)]

    #[test]
    fn push_targets_population_uses_roster_trust_and_phone_class() {
        let profile = Profile::parse(
            &serde_json::json!({"device_key_path":"/fixture/device.key","peers":[{
                "name":"operator's handset", "public_key_hex":key(0x11).to_hex(),
                "bind_identity":{"project_root":"/phone-project","session":"phone-session"}
            }]})
            .to_string(),
            key(0xff),
        )
        .unwrap();
        let mut entries = Vec::new();
        for (byte, class, trust) in [
            (0x11, Some(DeviceClass::Phone), LocalTrust::Verified),
            (0x22, Some(DeviceClass::Sim), LocalTrust::Verified),
            (0x33, Some(DeviceClass::Computer), LocalTrust::Verified),
            (0x44, None, LocalTrust::Verified),
            (0x55, Some(DeviceClass::Phone), LocalTrust::Pending),
            (0x66, Some(DeviceClass::Phone), LocalTrust::Revoked),
            (0x77, Some(DeviceClass::Phone), LocalTrust::Verified),
            (0x88, Some(DeviceClass::Phone), LocalTrust::Verified),
        ] {
            let mut entry = RosterEntry::local(trust, u64::from(byte));
            entry.device_class = class;
            entries.push((key(byte), entry));
        }
        for (byte, membership) in [
            (0x99, OrgMembership::Member),
            (0xaa, OrgMembership::Suspended),
            (0xbb, OrgMembership::Dissolved),
            (0xcc, OrgMembership::Tombstoned),
        ] {
            let mut entry = RosterEntry::local(LocalTrust::Pending, u64::from(byte));
            entry.provenance = Provenance::OrgGrant(membership);
            entry.device_class = Some(DeviceClass::Phone);
            entries.push((key(byte), entry));
        }
        entries.reverse();
        let targets = select_push_targets(entries, &profile, |peer| peer == key(0x77));
        let mut expected = vec![
            PushTarget {
                public_key: key(0x11),
                name: "operator's handset".into(),
            },
            PushTarget {
                public_key: key(0x88),
                name: key(0x88).fingerprint(),
            },
            PushTarget {
                public_key: key(0x99),
                name: key(0x99).fingerprint(),
            },
        ];
        expected.sort_by_key(|target| target.public_key.fingerprint());
        assert_eq!(
            targets, expected,
            "only verified non-tombstoned phones are push targets"
        );
    }
