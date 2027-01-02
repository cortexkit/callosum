use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Mutex as StdMutex,
    },
};

use fed_core::identity::DeviceKeypair;
use serde_json::{json, Value};

use super::*;
use crate::{config_consent::ServiceError, store::ApproverDevice};

fn peer() -> PublicKey {
    DeviceKeypair::generate().unwrap().public()
}

fn key(n: u8) -> ApprovalKey {
    let point = p256::SecretKey::from_slice(&[n; 32]).unwrap().public_key();
    ApprovalKey::parse(&point.to_sec1_bytes_uncompressed()).unwrap()
}

trait Uncompressed {
    fn to_sec1_bytes_uncompressed(&self) -> Vec<u8>;
}

impl Uncompressed for p256::PublicKey {
    fn to_sec1_bytes_uncompressed(&self) -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        self.to_encoded_point(false).as_bytes().to_vec()
    }
}

/// What this computer's store holds.
#[derive(Default, Clone)]
struct Here {
    /// Eligible phones: pairing, key.
    phones: BTreeMap<PublicKey, (&'static str, Option<u8>)>,
    app: Option<(PublicKey, &'static str, u8)>,
    /// Paired, but a computer or a device that doesn't count now.
    others: BTreeMap<PublicKey, &'static str>,
    being_paired: Vec<PublicKey>,
    own: Option<u8>,
    unreadable: bool,
}

struct Store {
    here: StdMutex<Here>,
    changes: watch::Sender<u64>,
    /// The store changes this often during the next reads.
    moves: StdMutex<usize>,
}

impl Store {
    fn change(&self, change: impl FnOnce(&mut Here)) {
        change(&mut self.here.lock().unwrap());
        self.changes.send_modify(|n| *n += 1);
    }
}

impl Local for Store {
    fn snapshot(&self) -> Result<ApproverSnapshot, StoreError> {
        let mut moves = self.moves.lock().unwrap();
        if *moves > 0 {
            *moves -= 1;
            self.changes.send_modify(|n| *n += 1);
        }
        let here = self.here.lock().unwrap().clone();
        if here.unreadable {
            return Err(StoreError::Backend("secret detail".into()));
        }
        let phones = here.phones.iter();
        Ok(ApproverSnapshot {
            devices: phones
                .clone()
                .map(|(peer, (pairing, bytes))| ApproverDevice {
                    peer: *peer,
                    class: DeviceClass::Phone,
                    pairing_id: (*pairing).to_owned(),
                    name: Some("Phone".into()),
                    key: bytes.map(key),
                })
                .chain(here.app.map(|(peer, pairing, bytes)| ApproverDevice {
                    peer,
                    class: DeviceClass::App,
                    pairing_id: pairing.into(),
                    name: None,
                    key: Some(key(bytes)),
                }))
                .collect(),
            own_key: here.own.map(key),
            paired: phones
                .map(|(peer, (pairing, _))| (*peer, (*pairing).to_owned()))
                .chain(
                    here.app
                        .map(|(peer, pairing, _)| (peer, pairing.to_owned())),
                )
                .chain(here.others.iter().map(|(p, id)| (*p, (*id).to_owned())))
                .collect(),
            being_paired: here.being_paired.into_iter().collect(),
        })
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn file(&self) -> Option<Arc<ExternalRevision>> {
        None
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Call {
    TakeOver(TakeOverRequest),
    Offer(ApproverKey, Option<PublicKey>),
    Place(PlaceRequest),
    End(EndWhat),
    Announced(String),
    List,
}

/// How the service fails to answer the next call.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    /// It did what it was asked, but its answer is lost.
    Lost,
    /// The request didn't reach the service and there is no answer.
    Dropped,
    /// The same, and the caller hears nothing at all.
    Silent,
    Refuses(&'static str),
}

#[derive(Default)]
struct Kept {
    taken: bool,
    /// A take-over was answered in this registration.
    first_done: bool,
    keys: Vec<ListedKey>,
    open: Vec<String>,
    notice: Option<TakenOverNotice>,
    calls: Vec<Call>,
    fault: Option<Fault>,
}

/// The service as its contract describes it.
struct FakeService {
    supported: AtomicBool,
    place_supported: AtomicBool,
    kept: StdMutex<Kept>,
    /// Runs while the service handles an offer.
    on_offer: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl FakeService {
    async fn answer<T>(
        &self,
        call: Call,
        act: impl FnOnce(&mut Kept) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let (fault, answer) = {
            let mut kept = self.kept.lock().unwrap();
            kept.calls.push(call);
            let fault = kept.fault.take();
            if let Some(Fault::Refuses(code)) = fault {
                return Err(Failure::Refused(code.into()));
            }
            if fault == Some(Fault::Dropped) {
                return Err(Failure::Unanswered);
            }
            (fault, act(&mut kept))
        };
        match fault {
            Some(Fault::Silent) => std::future::pending().await,
            Some(_) => Err(Failure::Unanswered),
            None => answer,
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.kept.lock().unwrap().calls.clone()
    }

    fn take_overs(&self) -> usize {
        let calls = self.calls();
        let of_kind = calls
            .iter()
            .filter(|call| matches!(call, Call::TakeOver(_)));
        of_kind.count()
    }

    fn offers(&self) -> Vec<ApproverKey> {
        let offers = self.calls().into_iter().filter_map(|call| match call {
            Call::Offer(device, _) => Some(device),
            _ => None,
        });
        offers.collect()
    }

    fn ends(&self) -> Vec<EndWhat> {
        let ends = self.calls().into_iter().filter_map(|call| match call {
            Call::End(what) => Some(what),
            _ => None,
        });
        ends.collect()
    }
}

fn first_done(kept: &Kept) -> Result<(), Failure> {
    if kept.first_done {
        Ok(())
    } else {
        Err(Failure::Refused(approver::TAKE_OVER_FIRST.into()))
    }
}

fn digest_of(device: &ApproverKey) -> String {
    key_fingerprint(&URL_SAFE_NO_PAD.decode(&device.public_key).unwrap())
}

fn listed(device: &ApproverKey, state: ListedState) -> ListedKey {
    let mut listed = ListedKey::new(digest_of(device), device.kind, state);
    listed.device_key = device.device_key.clone();
    listed.pairing_id = device.pairing_id.clone();
    listed
}

#[async_trait::async_trait]
impl Service for Arc<FakeService> {
    fn supported(&self) -> bool {
        self.supported.load(SeqCst)
    }

    async fn take_over(&self, request: TakeOverRequest) -> Result<TakeOverReply, Failure> {
        self.answer(Call::TakeOver(request.clone()), |kept| {
            kept.first_done = true;
            let result = if kept.taken {
                TakeOverResult::AlreadyTaken
            } else {
                let devices = request.devices.iter();
                kept.keys = devices.map(|d| listed(d, ListedState::Taken)).collect();
                TakeOverResult::Taken
            };
            kept.taken = true;
            Ok(TakeOverReply::new(
                result,
                kept.keys.clone(),
                kept.open.clone(),
                kept.notice.clone(),
            ))
        })
        .await
    }

    async fn offer(
        &self,
        device: ApproverKey,
        added_by: Option<PublicKey>,
    ) -> Result<ListedState, Failure> {
        if let Some(act) = self.on_offer.lock().unwrap().take() {
            act();
        }
        self.answer(Call::Offer(device.clone(), added_by), |kept| {
            first_done(kept)?;
            let key = digest_of(&device);
            if let Some(listed) = kept.keys.iter().find(|listed| listed.key == key) {
                return Ok(listed.state);
            }
            let places = kept.open.len();
            kept.open
                .retain(|open| Some(open) != device.device_key.as_ref());
            let state = if kept.open.len() < places {
                ListedState::Taken
            } else {
                ListedState::Waits
            };
            kept.keys.push(listed(&device, state));
            Ok(state)
        })
        .await
    }

    fn supports_place(&self) -> bool {
        self.place_supported.load(SeqCst)
    }

    async fn place(&self, request: PlaceRequest) -> Result<(), Failure> {
        self.answer(Call::Place(request.clone()), |kept| {
            first_done(kept)?;
            assert!(!kept.open.contains(&request.device_key));
            if let Some(key) = kept
                .keys
                .iter_mut()
                .find(|key| key.device_key.as_ref() == Some(&request.device_key))
            {
                assert_eq!(
                    key.state,
                    ListedState::Waits,
                    "a place must not be sent twice"
                );
                key.state = ListedState::Taken;
            } else {
                kept.open.push(request.device_key);
            }
            Ok(())
        })
        .await
    }

    async fn end(&self, what: EndWhat) -> Result<(), Failure> {
        self.answer(Call::End(what.clone()), |kept| {
            first_done(kept)?;
            match what {
                EndWhat::Key(key) => kept.keys.retain(|listed| listed.key != key),
                EndWhat::DeviceKey(device) => {
                    kept.keys
                        .retain(|listed| listed.device_key.as_ref() != Some(&device));
                    kept.open.retain(|open| *open != device);
                }
                _ => unreachable!(),
            }
            Ok(())
        })
        .await
    }

    async fn announced(&self, id: String) -> Result<(), Failure> {
        self.answer(Call::Announced(id), |kept| {
            kept.notice = None;
            Ok(())
        })
        .await
    }

    async fn read(&self) -> Result<ReadReply, Failure> {
        self.answer(Call::List, |kept| {
            first_done(kept)?;
            Ok(ReadReply::new(
                "1".into(),
                kept.keys.clone(),
                kept.open.clone(),
            ))
        })
        .await
    }
}

struct Rig {
    approvers: Arc<Approvers>,
    service: Arc<FakeService>,
    store: Arc<Store>,
    registered: watch::Sender<u64>,
    computer: PublicKey,
}

/// Agent Coordination, which takes notices once it is up.
#[derive(Default)]
struct Notices {
    up: AtomicBool,
    tried: StdMutex<Vec<Value>>,
}

#[async_trait::async_trait]
impl ModuleService for Notices {
    async fn call(&self, _: &str, params: Value, _: Duration) -> Result<Value, ServiceError> {
        self.tried.lock().unwrap().push(params);
        if self.up.load(SeqCst) {
            return Ok(json!({}));
        }
        // Like a refusal that the notices kept in the store count as delivered.
        Err(ServiceError {
            code: Some("invalid_request".into()),
            message: "not now".into(),
        })
    }
}

impl Rig {
    fn new(here: Here) -> Self {
        let service = Arc::new(FakeService {
            supported: AtomicBool::new(true),
            place_supported: AtomicBool::new(true),
            kept: StdMutex::default(),
            on_offer: StdMutex::default(),
        });
        let store = Arc::new(Store {
            here: StdMutex::new(here),
            changes: watch::Sender::new(0),
            moves: StdMutex::new(0),
        });
        let (registered, registrations) = watch::channel(0);
        let computer = peer();
        let approvers = Approvers::with(
            Box::new(Arc::clone(&service)),
            Arc::clone(&store) as Arc<dyn Local>,
            computer,
            registrations,
        );
        Self {
            approvers,
            service,
            store,
            registered,
            computer,
        }
    }

    /// The service has a list from an earlier start.
    fn with_list(self, keys: Vec<ListedKey>, open: &[PublicKey]) -> Self {
        let mut kept = self.kept();
        kept.taken = true;
        kept.keys = keys;
        kept.open = open.iter().map(|device| device.to_hex()).collect();
        drop(kept);
        self
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.service.kept.lock().unwrap()
    }

    fn run(&self) -> (tokio::task::JoinHandle<()>, Arc<Notices>, CancellationToken) {
        let (notices, shutdown) = (Arc::new(Notices::default()), CancellationToken::new());
        let running = Arc::clone(&self.approvers).run(notices.clone(), shutdown.clone());
        (tokio::spawn(running), notices, shutdown)
    }

    fn reconnect(&self) {
        self.kept().first_done = false;
        self.registered.send_modify(|n| *n += 1);
    }

    fn stored(&self) -> Vec<ApproverKey> {
        let keys = wire_keys(&self.store.snapshot().unwrap());
        keys.into_iter().map(|(_, key)| key).collect()
    }

    async fn offer(&self, device: &ApproverKey) -> Result<ListedState, String> {
        self.approvers.offer(device.clone(), None, &|| true).await
    }
}

/// The clock of these tests stands still while there is work, so this takes no real time.
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    timeout(Duration::from_secs(600), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never happened: {what}"));
}

async fn a_while() {
    tokio::time::sleep(Duration::from_secs(20)).await;
}

#[tokio::test]
async fn accepting_a_new_computer_places_only_its_adder_and_keeps_it_while_waiting() {
    use crate::new_computer_join::accept_saved_for_test;
    use fed_core::{rdv::AccountSigningKeyPair, time::now_ms};
    use fed_store::store::{
        ApprovalDevice, ApprovalDeviceClass, ApprovalSource, ComputerApproval, NewComputerJoin,
        SaveApproval,
    };

    let root = std::env::temp_dir().join(format!("adder-place-{}", rand::random::<u64>()));
    std::fs::create_dir(&root).unwrap();
    const REQUEST: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
    for (name, computer, supported, fault) in [
        ("computer", true, true, None),
        ("phone", false, true, None),
        ("old", true, false, None),
        ("lost", true, true, Some(Fault::Lost)),
        ("dropped", true, true, Some(Fault::Dropped)),
        (
            "refused",
            true,
            true,
            Some(Fault::Refuses(approver::NOT_CONFIRMED)),
        ),
    ] {
        let store = Arc::new(
            FedStore::open(&cortexkit_store::StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: root
                        .join(format!("{name}.db"))
                        .to_string_lossy()
                        .into_owned(),
                },
            })
            .unwrap(),
        );
        let rig = Rig::new(Here::default());
        let approvers = Approvers::with(
            Box::new(rig.service.clone()),
            store.clone(),
            rig.computer,
            rig.registered.subscribe(),
        );
        let adder = DeviceKeypair::generate().unwrap();
        let introduced = peer();
        let class = if computer {
            ApprovalDeviceClass::Computer
        } else {
            ApprovalDeviceClass::Phone
        };
        let material = NewComputerJoin {
            name: "This computer".into(),
            account: REQUEST.into(),
            pin: AccountSigningKeyPair::from_seed("key", [7; 32]).pin(),
            machine_key_id: "machine:1".into(),
            machine_public_key: adder.cloud_signing_public_hex().unwrap(),
            connect_only: false,
        };
        let machine_id = |n: &str| subc_protocol::MachineId::parse(&n.repeat(16)).unwrap();
        let approval = ComputerApproval {
            id: [1; 16],
            run: [2; 32],
            account_binding: "an account".into(),
            request: Some(REQUEST.into()),
            approver: adder.public(),
            approver_name: "Adder".into(),
            approver_class: class,
            source: ApprovalSource::ExchangeNew,
            effective_after_ms: 600_000,
            devices: vec![
                ApprovalDevice {
                    key: introduced,
                    class: ApprovalDeviceClass::Computer,
                    ed25519: None,
                    machine_key: None,
                    machine_id: Some(machine_id("12")),
                    name: "Introduced".into(),
                    enrollment_id: None,
                    replaces: None,
                    phone_proof: None,
                },
                ApprovalDevice {
                    key: adder.public(),
                    class,
                    ed25519: Some(
                        hex::decode(&material.machine_public_key)
                            .unwrap()
                            .try_into()
                            .unwrap(),
                    ),
                    machine_key: None,
                    machine_id: computer.then(|| machine_id("34")),
                    name: "Adder".into(),
                    enrollment_id: None,
                    replaces: None,
                    phone_proof: None,
                },
            ],
        };
        assert!(matches!(
            store
                .new_computer_save_approval(rig.computer, &approval, &material, REQUEST, now_ms())
                .unwrap(),
            SaveApproval::Stored(_)
        ));
        assert!(store.approver_snapshot().unwrap().being_paired.is_empty());
        approvers.compare_in_turn().await.unwrap();
        rig.service.place_supported.store(supported, SeqCst);
        rig.kept().fault = fault;
        for _ in 0..2 {
            let result = accept_saved_for_test(&store, REQUEST, approvers.clone());
            let subc_client_rs::HandlerOutcome::Response(body) = result else {
                panic!("{name}: {result:?}");
            };
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"accepted": true})
            );
        }
        timeout(
            Duration::from_secs(30),
            approvers.wait_for_adder(adder.public()),
        )
        .await
        .unwrap();

        let calls = rig.service.calls();
        let places: Vec<_> = calls
            .iter()
            .filter_map(|call| match call {
                Call::Place(place) => Some(place.clone()),
                _ => None,
            })
            .collect();
        let expected = PlaceRequest::new(
            adder.public().to_hex(),
            if computer { vec!["app".into()] } else { vec![] },
        );
        assert_eq!(
            places,
            match (supported, fault) {
                (false, _) => vec![],
                (true, Some(Fault::Dropped)) => vec![expected; 2],
                (true, _) => vec![expected],
            },
            "{name}"
        );
        assert_eq!(
            calls.contains(&Call::List),
            matches!(fault, Some(Fault::Lost | Fault::Dropped)),
            "{name}"
        );

        let snapshot = store.approver_snapshot().unwrap();
        assert!(snapshot.paired.is_empty());
        assert_eq!(snapshot.being_paired, BTreeSet::from([adder.public()]));
        approvers.compare_in_turn().await.unwrap();
        assert!(rig.service.ends().is_empty(), "{name}");
        if supported && !matches!(fault, Some(Fault::Refuses(_))) {
            assert_eq!(rig.kept().open, [adder.public().to_hex()], "{name}");
            store.new_computer_join_end(REQUEST).unwrap();
            approvers.compare_in_turn().await.unwrap();
            assert_eq!(
                rig.service.ends(),
                [EndWhat::DeviceKey(adder.public().to_hex())]
            );
            assert!(rig.kept().open.is_empty());
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_lost_place_answer_is_recovered_if_it_already_took_the_adders_waiting_key() {
    let phone = peer();
    let key = phone_key(phone, "phone:1", 1);
    let request = PlaceRequest::new(phone.to_hex(), vec![]);
    for (fault, sends) in [(Fault::Lost, 1), (Fault::Dropped, 2)] {
        let rig = Rig::new(phones(&[(phone, "phone:1", Some(1))]))
            .with_list(vec![listed(&key, ListedState::Waits)], &[]);
        rig.approvers.compare_in_turn().await.unwrap();
        rig.kept().fault = Some(fault);
        rig.approvers.place_in_turn(&request).await.unwrap();
        let calls = rig.service.calls();
        assert_eq!(
            calls
                .iter()
                .filter(|call| **call == Call::Place(request.clone()))
                .count(),
            sends
        );
        assert!(calls.contains(&Call::List));
        assert!(rig.kept().open.is_empty());
        assert_eq!(rig.kept().keys[0].state, ListedState::Taken);
    }
}

fn phones(devices: &[(PublicKey, &'static str, Option<u8>)]) -> Here {
    Here {
        phones: devices.iter().map(|&(p, id, k)| (p, (id, k))).collect(),
        ..Here::default()
    }
}

fn phone_key(device: PublicKey, pairing: &str, n: u8) -> ApproverKey {
    let (alg, bytes) = wire_key(&key(n)).unwrap();
    let (hex, pairing) = (device.to_hex(), pairing.to_owned());
    ApproverKey::paired(
        ApproverKind::Phone,
        alg,
        bytes,
        hex,
        pairing,
        Some("Phone".into()),
    )
}

fn own_key(kind: ApproverKind, n: u8) -> ApproverKey {
    let (alg, bytes) = wire_key(&key(n)).unwrap();
    ApproverKey::own(kind, alg, bytes)
}

#[tokio::test(start_paused = true)]
async fn nothing_is_taken_over_until_the_keys_can_be_read_and_then_all_of_them() {
    let phone = peer();
    let mut here = phones(&[(phone, "p:1", Some(1)), (peer(), "p:2", None)]);
    here.own = Some(2);
    here.unreadable = true;
    let rig = Rig::new(here);
    let (_task, _, _) = rig.run();
    a_while().await;
    let error = rig.offer(&phone_key(phone, "p:1", 1)).await.unwrap_err();
    assert_eq!(error, Failure::Unreadable.to_string());
    assert_eq!(rig.service.calls(), []);

    // No signal tells that the store can be read again.
    rig.store.here.lock().unwrap().unreadable = false;
    until("a take-over", || !rig.service.calls().is_empty()).await;
    let all = rig.stored();
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].kind, ApproverKind::Local);
    let request = TakeOverRequest::new(rig.computer.to_hex(), all);
    assert_eq!(rig.service.calls(), [Call::TakeOver(request)]);
}

/// The service then remembers that there was nothing, so it must be true.
#[tokio::test(start_paused = true)]
async fn an_empty_list_is_taken_over_as_well() {
    let rig = Rig::new(Here::default());
    let (_task, _, _) = rig.run();
    until("a take-over", || !rig.service.calls().is_empty()).await;
    let request = TakeOverRequest::new(rig.computer.to_hex(), Vec::new());
    assert_eq!(rig.service.calls(), [Call::TakeOver(request)]);
}

#[tokio::test(start_paused = true)]
async fn a_take_over_is_sent_again_after_a_lost_answer_or_a_silent_service() {
    for fault in [Fault::Lost, Fault::Silent] {
        let rig = Rig::new(phones(&[(peer(), "p:1", Some(1))]));
        rig.kept().fault = Some(fault);
        let (_task, _, _) = rig.run();
        until("a second take-over", || rig.service.take_overs() == 2).await;
        a_while().await;
        let calls = rig.service.calls();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert_eq!(calls[0], calls[1]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_registration_before_the_reporter_starts_is_not_historic() {
    let phone = peer();
    let rig = Rig::new(phones(&[(phone, "p:1", None)]));
    rig.store.change(|here| here.unreadable = true);
    assert!(!rig.approvers.before_registration().await);
    assert!(rig.service.calls().is_empty());
    rig.store.change(|here| here.unreadable = false);
    assert!(rig.approvers.before_registration().await);
    rig.store.change(|here| {
        here.phones.insert(phone, ("p:1", Some(1)));
    });
    assert_eq!(
        rig.offer(&phone_key(phone, "p:1", 1)).await,
        Ok(ListedState::Waits)
    );
    assert!(
        matches!(&rig.service.calls()[0], Call::TakeOver(request) if request.devices.is_empty())
    );
}

#[tokio::test(start_paused = true)]
async fn retrying_the_first_takeover_cannot_adopt_a_new_registration() {
    let phone = peer();
    let rig = Rig::new(phones(&[(phone, "p:1", Some(1))]));
    rig.kept().fault = Some(Fault::Refuses("busy"));
    assert!(rig.approvers.compare_in_turn().await.is_err());
    rig.store.change(|here| {
        here.phones.insert(phone, ("p:1", Some(2)));
    });
    rig.approvers.compare_in_turn().await.unwrap();
    assert!(rig.kept().keys.is_empty());
    assert_eq!(
        rig.offer(&phone_key(phone, "p:1", 2)).await,
        Ok(ListedState::Waits)
    );
}

#[tokio::test(start_paused = true)]
async fn live_registration_uses_the_local_name_even_when_the_request_has_none() {
    let phone = peer();
    let rig = Rig::new(phones(&[(phone, "p:1", Some(1))])).with_list(Vec::new(), &[phone]);
    let mut device = phone_key(phone, "p:1", 1);
    for name in [None, Some("Other".into())] {
        device.name = name;
        rig.offer(&device).await.unwrap();
        assert_eq!(
            rig.service.offers().last().unwrap().name.as_deref(),
            Some("Phone")
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_offer_takes_over_first_and_no_registration_offers_a_stored_key() {
    let (phone, other) = (peer(), peer());
    let rig = Rig::new(phones(&[(phone, "p:1", Some(1)), (other, "p:2", Some(2))]))
        .with_list(Vec::new(), &[phone]);
    // Nothing runs yet.
    let (first, second) = (phone_key(phone, "p:1", 1), phone_key(other, "p:2", 2));
    assert_eq!(rig.offer(&first).await, Ok(ListedState::Taken));
    assert_eq!(rig.offer(&second).await, Ok(ListedState::Waits));
    assert_eq!(rig.offer(&second).await, Ok(ListedState::Waits));
    assert!(matches!(rig.service.calls()[0], Call::TakeOver(_)));
    assert_eq!(rig.service.take_overs(), 1);
    assert_eq!(
        rig.service.offers(),
        [first.clone(), second.clone(), second.clone()]
    );

    // The service lost its list, and only the store names the keys.
    rig.kept().keys.clear();
    let (_task, _, _) = rig.run();
    for registration in [2, 4] {
        rig.reconnect();
        until("a take-over", || rig.service.take_overs() == registration).await;
        rig.store.change(|_| {});
        until("a fresh list", || {
            rig.service.take_overs() == registration + 1
        })
        .await;
    }
    assert_eq!(rig.service.offers().len(), 3);
    assert_eq!(rig.service.ends(), []);
    // The device registers again, which is a live input.
    assert_eq!(rig.offer(&first).await, Ok(ListedState::Waits));
    assert_eq!(rig.service.take_overs(), 5);
}

#[tokio::test(start_paused = true)]
async fn a_pairing_and_removal_between_reads_closes_the_unseen_place() {
    let rig = Rig::new(Here::default());
    let (_task, _, _) = rig.run();
    until("initial list", || rig.service.take_overs() == 1).await;
    let device = peer().to_hex();
    rig.kept().open.push(device.clone());
    rig.store.change(|_| {});
    until("place closed", || rig.kept().open.is_empty()).await;
    assert_eq!(rig.service.ends(), [EndWhat::DeviceKey(device)]);
    tokio::time::sleep(BACKSTOP * 2).await;
    assert_eq!(
        rig.service.take_overs(),
        2,
        "the timer must not poll the service"
    );
}

#[tokio::test(start_paused = true)]
async fn only_what_is_not_paired_any_more_is_ended() {
    let [kept, away, unpaired, repaired, replaced, keyless, again, waiting] =
        std::array::from_fn(|_| peer());
    let [computer, gone_computer, pairing] = std::array::from_fn(|_| peer());
    let mut here = phones(&[
        (kept, "p:1", Some(1)),
        (repaired, "p:2", None),
        (replaced, "p:3", Some(3)),
        (keyless, "p:4", None),
        (waiting, "p:5", None),
    ]);
    here.others = [(away, "p:6"), (computer, "p:7")].into();
    here.being_paired = vec![again, pairing];
    here.own = Some(9);
    let old = |device, pairing, n| listed(&phone_key(device, pairing, n), ListedState::Taken);
    let own = |kind, n| listed(&own_key(kind, n), ListedState::Taken);
    let keys = vec![
        old(kept, "p:1", 1),
        old(away, "p:6", 11),
        old(unpaired, "p:0", 12),
        old(repaired, "p:0", 13),
        old(replaced, "p:3", 14),
        old(keyless, "p:4", 15),
        old(again, "p:0", 16),
        own(ApproverKind::Vault, 9),
        own(ApproverKind::Local, 17),
    ];
    let open = [repaired, again, waiting, computer, gone_computer, pairing];
    let rig = Rig::new(here).with_list(keys.clone(), &open);
    let (_task, _, _) = rig.run();
    until("a take-over", || rig.service.take_overs() == 1).await;
    a_while().await;

    let ended = |n| EndWhat::Key(digest(&key(n)));
    assert_eq!(
        rig.service.ends(),
        [
            EndWhat::DeviceKey(unpaired.to_hex()),
            ended(13),
            ended(14),
            ended(15),
            ended(16),
            ended(17),
            EndWhat::DeviceKey(gone_computer.to_hex()),
        ]
    );
    assert_eq!(
        rig.kept().keys,
        [keys[0].clone(), keys[1].clone(), keys[7].clone()]
    );

    // The same registration goes on: a device without a key is unpaired, a pairing isn't
    // finished, and a device that didn't count is unpaired.
    rig.store.change(|here| {
        here.phones.remove(&waiting);
        here.others.remove(&away);
        here.being_paired.clear();
        here.others.insert(again, "p:8");
    });
    until("the ends", || rig.service.ends().len() == 10).await;
    a_while().await;
    let mut last = rig.service.ends().split_off(7);
    let first_two: Vec<_> = last.drain(..1).collect();
    assert_eq!(first_two, [EndWhat::DeviceKey(away.to_hex())]);
    for device in [waiting, pairing] {
        assert!(last.contains(&EndWhat::DeviceKey(device.to_hex())));
    }
    assert_eq!(rig.service.take_overs(), 2);
    let mut open: Vec<_> = [repaired, again, computer].map(|p| p.to_hex()).into();
    open.sort();
    rig.kept().open.sort();
    assert_eq!(rig.kept().open, open);
}

#[tokio::test(start_paused = true)]
async fn a_failed_end_is_repeated_and_a_moving_store_ends_nothing() {
    let unpaired = peer();
    let old = listed(&phone_key(unpaired, "p:0", 1), ListedState::Taken);
    let rig = Rig::new(phones(&[(unpaired, "p:0", Some(1))])).with_list(vec![old], &[]);
    rig.approvers.compare_in_turn().await.unwrap();

    rig.store.change(|here| here.phones.clear());
    *rig.store.moves.lock().unwrap() = ATTEMPTS;
    let compared = rig.approvers.compare_in_turn().await;
    assert_eq!(compared, Err(Failure::Moving));
    assert_eq!(rig.service.ends(), []);

    let ended = EndWhat::DeviceKey(unpaired.to_hex());
    rig.kept().fault = Some(Fault::Refuses("busy"));
    let compared = rig.approvers.compare_in_turn().await;
    assert_eq!(compared, Err(Failure::Refused("busy".into())));
    rig.kept().fault = None;
    rig.approvers.compare_in_turn().await.unwrap();
    // The new answer still named the key.
    assert_eq!(rig.service.take_overs(), 2);
    assert_eq!(rig.service.ends(), [ended.clone(), ended]);
    assert_eq!(rig.kept().keys, []);
}

#[tokio::test(start_paused = true)]
async fn an_offer_names_the_source_and_must_match_the_store() {
    let phone = peer();
    let mut here = phones(&[(phone, "p:2", Some(1))]);
    here.own = Some(2);
    let rig = Rig::new(here).with_list(Vec::new(), &[]);
    for refused in [
        phone_key(phone, "p:1", 1),
        phone_key(phone, "p:2", 3),
        phone_key(peer(), "p:2", 1),
        own_key(ApproverKind::Local, 1),
        own_key(ApproverKind::Vault, 3),
        own_key(ApproverKind::Phone, 2),
    ] {
        let error = rig.offer(&refused).await.unwrap_err();
        assert_eq!(error, Failure::NotCurrent.to_string(), "{refused:?}");
    }
    assert_eq!(rig.service.offers(), []);
    let sources = [
        phone_key(phone, "p:2", 1),
        own_key(ApproverKind::Vault, 2),
        own_key(ApproverKind::Local, 2),
    ];
    for device in &sources {
        assert_eq!(rig.offer(device).await, Ok(ListedState::Waits));
    }
    assert_eq!(rig.service.offers(), sources);
    // The service has the vault's key now, and the store can't say whose key it is.
    let (_task, _, _) = rig.run();
    a_while().await;
    assert_eq!(rig.service.ends(), []);
    assert_eq!(rig.kept().keys[1].kind, ApproverKind::Vault);
}

#[tokio::test(start_paused = true)]
async fn a_key_stands_as_the_service_has_it_now() {
    let (phone, other) = (peer(), peer());
    let mut here = phones(&[(phone, "p:1", Some(1))]);
    here.own = Some(2);
    let rig = Rig::new(here).with_list(Vec::new(), &[]);
    let (device, stranger) = (phone.to_hex(), other.to_hex());
    let (mine, own) = (key(1).fingerprint(), key(2).fingerprint());

    let standing = rig.approvers.standing(&mine, Some(&device)).await;
    assert_eq!(standing, None, "nothing was handed over yet");
    rig.approvers.compare_in_turn().await.unwrap();
    let standing = rig.approvers.standing(&mine, Some(&device)).await;
    assert_eq!(standing, Some("not_listed"));

    rig.offer(&phone_key(phone, "p:1", 1)).await.unwrap();
    let standing = rig.approvers.standing(&mine, Some(&device)).await;
    assert_eq!(standing, Some("waits"));
    // A person says yes. Nothing tells Connected Devices.
    rig.kept().keys[0].state = ListedState::Taken;
    let standing = rig.approvers.standing(&mine, Some(&device)).await;
    assert_eq!(standing, Some("counts"));
    for (key, device) in [
        (&mine, Some(stranger.as_str())),
        (&mine, None),
        (&own, None),
    ] {
        let standing = rig.approvers.standing(key, device).await;
        assert_eq!(standing, Some("not_listed"));
    }

    rig.kept().fault = Some(Fault::Refuses("approver_store_unavailable"));
    let standing = rig.approvers.standing(&mine, Some(&device)).await;
    assert_eq!(standing, None, "an app hears nothing instead of a guess");
}

/// An offer can wait longer than the connection lasts that brought the key.
#[tokio::test(start_paused = true)]
async fn an_offer_ends_with_the_connection_that_brought_the_key() {
    let phone = peer();
    let rig = Rig::new(phones(&[(phone, "p:1", Some(1))])).with_list(Vec::new(), &[]);
    let device = phone_key(phone, "p:1", 1);
    let standing = AtomicBool::new(true);
    let live = || standing.load(SeqCst);

    let lane = rig.approvers.state.lock().await;
    let ends_while_waiting = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        standing.store(false, SeqCst);
        drop(lane);
    };
    let (answer, ()) = tokio::join!(
        rig.approvers.offer(device.clone(), None, &live),
        ends_while_waiting
    );
    assert_eq!(answer, Err(Failure::NotLive.to_string()));
    assert_eq!(rig.service.calls(), []);

    // It ends during the take-over that comes before the offer.
    let no_take_over_yet = || rig.service.take_overs() == 0;
    let answer = rig
        .approvers
        .offer(device.clone(), None, &no_take_over_yet)
        .await;
    assert_eq!(answer, Err(Failure::NotLive.to_string()));
    assert_eq!(rig.service.take_overs(), 1);
    assert_eq!(rig.service.offers(), []);

    standing.store(true, SeqCst);
    let answer = rig.approvers.offer(device.clone(), None, &live).await;
    assert_eq!(answer, Ok(ListedState::Waits));
    assert_eq!(rig.service.offers(), [device]);
}

#[tokio::test(start_paused = true)]
async fn only_the_adders_live_app_offer_waits_for_placement() {
    let (adder, app, phone) = (peer(), peer(), peer());
    let rig = Rig::new(Here {
        app: Some((app, "app:1", 1)),
        ..phones(&[(phone, "phone:1", Some(2))])
    })
    .with_list(Vec::new(), &[]);
    rig.approvers.compare_in_turn().await.unwrap();
    let device = rig
        .stored()
        .into_iter()
        .find(|key| key.kind == ApproverKind::PairedDesktop)
        .unwrap();
    let placement = rig.approvers.prepare_place_adder(adder);

    let live = AtomicBool::new(true);
    let is_live = || live.load(SeqCst);
    let matching = rig.approvers.offer(device.clone(), Some(adder), &is_live);
    tokio::pin!(matching);
    assert!(futures_util::poll!(&mut matching).is_pending());
    assert_eq!(
        rig.offer(&phone_key(phone, "phone:1", 2)).await,
        Ok(ListedState::Waits)
    );
    assert!(futures_util::poll!(&mut matching).is_pending());
    live.store(false, SeqCst);
    drop(placement);
    assert_eq!(matching.await, Err(Failure::NotLive.to_string()));
    assert_eq!(rig.service.offers().len(), 1);

    live.store(true, SeqCst);
    let _still_placing = rig.approvers.prepare_place_adder(adder);
    let started = tokio::time::Instant::now();
    assert_eq!(
        rig.approvers
            .offer(device.clone(), Some(adder), &is_live)
            .await,
        Ok(ListedState::Waits)
    );
    assert!(started.elapsed() < OFFER_WAIT);
    assert!(started.elapsed() >= ADDER_WAIT);
    assert!(rig
        .service
        .calls()
        .contains(&Call::Offer(device, Some(adder))));
}

#[tokio::test(start_paused = true)]
async fn an_answer_of_an_earlier_registration_does_not_count() {
    let phone = peer();
    let device = phone_key(phone, "p:1", 1);
    // Silent during the take-over, or during the offer after it.
    for silent_offer in [false, true] {
        let rig = Rig::new(phones(&[(phone, "p:1", Some(1))])).with_list(Vec::new(), &[]);
        if silent_offer {
            rig.approvers.compare_in_turn().await.unwrap();
        }
        rig.kept().fault = Some(Fault::Silent);
        let sent = rig.service.calls().len() + 1;
        let next = async {
            until("the silent call", || rig.service.calls().len() == sent).await;
            rig.reconnect();
        };
        let started = tokio::time::Instant::now();
        let (answer, ()) = tokio::join!(rig.offer(&device), next);
        assert_eq!(answer, Ok(ListedState::Waits));
        assert!(started.elapsed() < CALL_WAIT);
        assert_eq!(rig.service.take_overs(), 2);
    }

    // The new connection stands before its registration is counted here.
    let rig = Rig::new(phones(&[(phone, "p:1", Some(1))])).with_list(Vec::new(), &[]);
    rig.approvers.compare_in_turn().await.unwrap();
    rig.kept().first_done = false;
    assert_eq!(rig.offer(&device).await, Ok(ListedState::Waits));
    assert_eq!(rig.service.take_overs(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_service_that_does_not_keep_the_list_hears_nothing_until_one_does() {
    let phone = peer();
    let rig = Rig::new(phones(&[(phone, "p:1", Some(1))]));
    assert!(!rig.approvers.take_over_answered());
    rig.service.supported.store(false, SeqCst);
    assert!(rig.approvers.take_over_answered());
    let (_task, _, _) = rig.run();
    a_while().await;
    // The answer comes even while the lane is taken.
    let lane = rig.approvers.state.lock().await;
    let device = phone_key(phone, "p:1", 1);
    let answer = rig.approvers.offer(device, None, &|| true);
    let answer = futures_util::FutureExt::now_or_never(answer).unwrap();
    assert_eq!(answer, Err(Failure::Unsupported.to_string()));
    drop(lane);
    assert_eq!(rig.service.calls(), []);

    rig.service.supported.store(true, SeqCst);
    rig.reconnect();
    assert!(!rig.approvers.take_over_answered());
    until("an answered take-over", || {
        rig.approvers.take_over_answered()
    })
    .await;
    assert_eq!(rig.service.take_overs(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_refused_take_over_waits_for_what_can_change_the_answer() {
    let phone = peer();
    let device = phone_key(phone, "p:1", 1);
    for (code, changes_help) in [
        (approver::STORE_UNAVAILABLE, false),
        (approver::COMPUTER_CHANGED, false),
        (approver::KEY_INVALID, true),
    ] {
        let rig = Rig::new(phones(&[(phone, "p:1", Some(1))]));
        rig.kept().fault = Some(Fault::Refuses(code));
        assert!(!rig.approvers.take_over_answered());
        let (_task, _, _) = rig.run();
        until("a refused take-over", || rig.approvers.take_over_answered()).await;
        assert_eq!(rig.service.take_overs(), 1, "{code}");
        // Neither time, nor a signal without a change, nor an offer.
        rig.store.change(|_| {});
        tokio::time::sleep(BACKSTOP * 2).await;
        let error = rig.offer(&device).await.unwrap_err();
        assert!(error.contains(code), "{error}");
        assert_eq!(rig.service.calls().len(), 1, "{code}");

        rig.store.change(|here| here.phones.clear());
        a_while().await;
        assert_eq!(rig.service.take_overs(), 1 + usize::from(changes_help));
        rig.reconnect();
        assert!(!rig.approvers.take_over_answered());
        until("a refused take-over on the new registration", || {
            rig.approvers.take_over_answered()
        })
        .await;
        assert_eq!(rig.service.take_overs(), 2 + usize::from(changes_help));
        rig.store.change(|here| {
            here.phones.insert(phone, ("p:1", Some(1)));
        });
        rig.offer(&device).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_key_whose_pairing_ends_during_its_offer_is_ended_at_once() {
    let phone = peer();
    let rig = Rig::new(phones(&[(phone, "p:1", Some(1))])).with_list(Vec::new(), &[phone]);
    let store = Arc::clone(&rig.store);
    *rig.service.on_offer.lock().unwrap() = Some(Box::new(move || {
        store.change(|here| here.phones.clear());
    }));
    let error = rig.offer(&phone_key(phone, "p:1", 1)).await.unwrap_err();
    assert_eq!(error, Failure::NotCurrent.to_string());
    assert_eq!(rig.service.offers().len(), 1);
    assert_eq!(rig.service.ends(), [EndWhat::DeviceKey(phone.to_hex())]);
    assert_eq!(rig.kept().keys, []);
}

#[tokio::test(start_paused = true)]
async fn the_service_hears_that_the_person_was_told_only_after_the_notice_was_taken() {
    let phone = peer();
    let rig = Rig::new(phones(&[(phone, "p:1", Some(1))]));
    rig.kept().notice = Some(TakenOverNotice::new("n1".into(), vec!["Phone".into()]));
    let (_task, notices, _) = rig.run();
    until("a post", || notices.tried.lock().unwrap().len() == 3).await;
    let told = || {
        let calls = rig.service.calls().into_iter();
        calls.filter(|call| matches!(call, Call::Announced(_)))
    };
    assert_eq!(told().count(), 0);
    // The notice holds up nothing else.
    rig.offer(&phone_key(phone, "p:1", 1)).await.unwrap();

    rig.kept().fault = Some(Fault::Lost);
    notices.up.store(true, SeqCst);
    until("the service hears it", || told().count() == 2).await;
    let posts = notices.tried.lock().unwrap().clone();
    assert_eq!(posts.len(), 4);
    assert!(posts.iter().all(|post| *post == posts[0]));
    assert!(posts[0]["title"].as_str().unwrap().starts_with("Phone can"));
    assert!(told().all(|call| call == Call::Announced("n1".into())));

    rig.reconnect();
    a_while().await;
    assert_eq!(told().count(), 2);
    assert_eq!(notices.tried.lock().unwrap().len(), 4);
}

#[tokio::test(start_paused = true)]
async fn the_end_of_the_program_waits_for_no_answer() {
    let phone = peer();
    let rig = Rig::new(phones(&[(phone, "p:1", Some(1))]));
    rig.kept().fault = Some(Fault::Silent);
    let (task, _, shutdown) = rig.run();
    until("a take-over", || rig.service.take_overs() == 1).await;
    let started = tokio::time::Instant::now();
    let device = phone_key(phone, "p:1", 1);
    let stop = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        shutdown.cancel();
        task.await.unwrap();
    };
    let (answer, ()) = tokio::join!(rig.offer(&device), stop);
    assert_eq!(answer, Err("Connected Devices is stopping".into()));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(rig.service.offers(), []);
}

/// One name that the service can't take would fail the whole take-over.
#[test]
fn names_fit_what_the_service_takes() {
    assert_eq!(wire_name(" \n Pat's\tphone "), Some("Pat'sphone".into()));
    assert_eq!(wire_name("\u{200B}\n "), None);
    let long = wire_name(&"名前".repeat(100)).unwrap();
    assert!((126..=approver::NAME_MAX_BYTES).contains(&long.len()));
}
