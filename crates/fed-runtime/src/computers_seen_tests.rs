use std::{collections::VecDeque, sync::Mutex};

use fed_core::identity::PublicKey;
use tokio::sync::mpsc;

use super::*;
use crate::store::RegistryAccountDevice;

fn device(key: u8, name: Option<&str>, serves: bool) -> RegistryAccountDevice {
    RegistryAccountDevice {
        public_key: PublicKey::try_from_bytes([key; 32]).unwrap(),
        name: name.map(str::to_owned),
        platform: "linux".into(),
        this_computer: false,
        serves,
        machine_id: None,
    }
}

fn account(devices: Vec<RegistryAccountDevice>) -> RegistryAccountDeviceList {
    RegistryAccountDeviceList {
        signed_in: true,
        synced: true,
        binding: Some("binding".into()),
        account_id: Some("account".into()),
        devices,
    }
}

fn system_name() -> Option<String> {
    Some("this-host".into())
}

#[test]
fn only_a_signed_list_names_the_accounts_computers() {
    let own = RegistryAccountDevice {
        this_computer: true,
        ..device(1, None, false)
    };
    let list = account(vec![
        device(3, Some("Study"), true),
        device(4, Some("A phone"), false),
        device(2, None, true),
        own,
    ]);
    let seen = computers_of(list.clone(), system_name);
    assert_eq!(seen.account_id.as_deref(), Some("account"));
    let names: Vec<_> = seen.computers.iter().map(|c| c.name.as_deref()).collect();
    assert_eq!(names, [Some("this-host"), None, Some("Study")]);
    let own: Vec<_> = seen.computers.iter().map(|c| c.this_computer).collect();
    assert_eq!(own, [true, false, false]);
    let key = PublicKey::try_from_bytes([3; 32]).unwrap();
    assert_eq!(seen.computers[2].account_device, key.to_hex());
    assert_eq!(seen.computers[2].fingerprint, key.fingerprint());

    for (signed_in, synced) in [(false, false), (true, false)] {
        let list = RegistryAccountDeviceList {
            signed_in,
            synced,
            ..list.clone()
        };
        assert_eq!(computers_of(list, system_name), ComputersSeen::default());
    }
}

struct Service {
    answers: Mutex<VecDeque<SeenError>>,
    calls: mpsc::UnboundedSender<ComputersSeen>,
}

#[async_trait::async_trait]
impl ComputersSeenService for Service {
    async fn computers_seen(&self, seen: &ComputersSeen) -> Result<(), SeenError> {
        self.calls.send(seen.clone()).unwrap();
        self.answers.lock().unwrap().pop_front().map_or(Ok(()), Err)
    }
}

#[tokio::test(start_paused = true)]
async fn the_service_hears_each_change_once_and_everything_after_a_new_registration() {
    let (calls, mut heard) = mpsc::unbounded_channel();
    let service = Service {
        answers: Mutex::new([SeenError::Unanswered("timeout".into())].into()),
        calls,
    };
    let list = Arc::new(Mutex::new(account(vec![device(3, Some("Study"), true)])));
    let read = {
        let list = Arc::clone(&list);
        move || Ok(list.lock().unwrap().clone())
    };
    let (registered, registrations) = watch::channel(0);
    let (changed, changes) = watch::channel(0);
    let reporting = report(read, &service, registrations, changes, system_name);
    let checks = async {
        // The first try gets no answer, so it's repeated.
        let first = heard.recv().await.unwrap();
        assert_eq!(first.computers.len(), 1);
        assert_eq!(heard.recv().await.unwrap(), first);

        // Nothing new: neither a signal without a change nor the time brings another call.
        changed.send_replace(1);
        assert!(timeout(3 * BACKSTOP, heard.recv()).await.is_err());

        list.lock().unwrap().devices.push(device(2, None, true));
        changed.send_replace(2);
        let second = heard.recv().await.unwrap();
        assert_eq!(second.computers.len(), 2);

        // A refusal isn't repeated until something changes.
        let refused = SeenError::Refused("unknown_control_op".into());
        service.answers.lock().unwrap().push_back(refused);
        registered.send_replace(1);
        assert_eq!(heard.recv().await.unwrap(), second);
        assert!(timeout(3 * BACKSTOP, heard.recv()).await.is_err());

        // Signed out, without a signal.
        list.lock().unwrap().signed_in = false;
        assert_eq!(heard.recv().await.unwrap(), ComputersSeen::default());
    };
    tokio::select! {
        () = reporting => panic!("the report ended"),
        () = checks => {}
    }
}
