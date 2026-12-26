use std::{
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use cortexkit_bus_client::{
    BucketItem, BucketWatch, BusClientOptions, ConnectionState, CreateOutcome, Error, HubBucket,
    HubClient,
};
use tokio::sync::watch;

use super::{Bucket, BucketCut, BucketEntry, BucketWriteError, FleetBucket, FleetCarrier, HubLink};

const DEADLINE: Duration = Duration::from_secs(10);
const INITIAL_RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(600);

/// The number of the next link to a hub.
static NEXT_LINK: AtomicU64 = AtomicU64::new(1);

pub(super) struct FleetHub {
    consumer: Arc<subc_client_rs::SubcConsumer>,
    sessions: Sessions,
}

/// The hub session that requests are sent on. It is empty while the hub isn't
/// connected or this computer's fleet isn't known.
struct Sessions(watch::Sender<Option<Session>>);

/// A bus client, as far as keeping a session needs one.
trait HubConnection: Send + Sync + 'static {
    fn state(&self) -> watch::Receiver<ConnectionState>;
    /// Counts reconnects. It closes when the client stops for good.
    fn changes(&self) -> watch::Receiver<u64>;
    fn has_hub(&self) -> bool;
    fn session(self: &Arc<Self>, fleet: String) -> Option<Session>;
}

impl HubConnection for HubClient {
    fn state(&self) -> watch::Receiver<ConnectionState> {
        self.connection_state()
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.connection_changes()
    }

    fn has_hub(&self) -> bool {
        self.hub().is_some()
    }

    fn session(self: &Arc<Self>, fleet: String) -> Option<Session> {
        let mut state = self.connection_state();
        let mut changes = self.connection_changes();
        state.borrow_and_update();
        changes.borrow_and_update();
        // Read after the receivers were marked: a client that has moved to another hub since
        // tells `changes`, and that ends this session.
        let link = HubLink {
            number: NEXT_LINK.fetch_add(1, Ordering::Relaxed),
            hub: self.hub().map(|hub| hub.id().to_owned()),
        };
        Some(Session {
            client: self.clone(),
            state,
            changes,
            link,
            fleet,
        })
    }
}

#[derive(Clone)]
struct Session {
    client: Arc<HubClient>,
    state: watch::Receiver<ConnectionState>,
    changes: watch::Receiver<u64>,
    link: HubLink,
    fleet: String,
}

impl Session {
    fn is_over(&self) -> bool {
        self.state.has_changed().unwrap_or(true) || self.changes.has_changed().unwrap_or(true)
    }

    async fn changed(&mut self) {
        tokio::select! {
            _ = self.state.changed() => {},
            _ = self.changes.changed() => {},
        }
    }

    async fn request<T>(
        &self,
        request: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        let mut session = self.clone();
        tokio::select! {
            biased;
            () = session.changed() => Err(Error::Transport("hub connection changed".into())),
            result = tokio::time::timeout(DEADLINE, request) =>
                result.unwrap_or_else(|_| Err(Error::Transport("hub bucket deadline elapsed".into()))),
        }
    }

    fn bucket(&self, bucket: Bucket) -> HubBucket {
        self.client.bucket(match bucket {
            Bucket::Records => "fleet-records",
            Bucket::Results => "fleet-record-results",
        })
    }
}

impl FleetHub {
    pub(super) fn new(consumer: Arc<subc_client_rs::SubcConsumer>) -> Self {
        Self {
            consumer,
            sessions: Sessions(watch::Sender::new(None)),
        }
    }

    fn session(&self, fleet: &str) -> Result<Session, BucketWriteError> {
        self.sessions
            .0
            .borrow()
            .as_ref()
            .filter(|session| session.fleet == fleet)
            .cloned()
            .ok_or_else(|| BucketWriteError::Unavailable("no connection for this fleet".into()))
    }

    pub(super) async fn unavailable(&self, fleet: &str) {
        if let Ok(mut session) = self.session(fleet) {
            session.changed().await;
        }
    }

    pub(super) fn close(&self) {
        self.sessions.close();
    }

    async fn run(&self, carrier: &Arc<FleetCarrier>) {
        let Ok(opts) = BusClientOptions::new("callosum") else {
            return;
        };
        self.sessions
            .keep_connected(carrier, || {
                HubClient::connect(self.consumer.clone(), opts.clone())
            })
            .await;
    }
}

impl Sessions {
    fn close(&self) {
        self.0.send_replace(None);
    }

    /// Follow one client after another. A client reconnects by itself after a
    /// lost connection. It doesn't when its first connection is refused, or
    /// when a later refusal is one it doesn't retry. The hub can still grant
    /// this computer access after that, so a new client asks again later.
    async fn keep_connected<C: HubConnection, F: Future<Output = Result<C, Error>>>(
        &self,
        carrier: &Arc<FleetCarrier>,
        mut connect: impl FnMut() -> F,
    ) {
        let mut retry = INITIAL_RETRY;
        loop {
            match connect().await {
                Ok(client) => {
                    let started = tokio::time::Instant::now();
                    self.follow(carrier, Arc::new(client)).await;
                    if started.elapsed() >= MAX_RETRY {
                        retry = INITIAL_RETRY;
                    }
                    tracing::debug!(target: "runtime", "fleet records hub client ended");
                }
                Err(error) => {
                    tracing::debug!(target: "runtime", %error, "fleet records hub connection unavailable");
                    carrier.hub_refused(error.to_string());
                }
            }
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(MAX_RETRY);
        }
    }

    /// Keep a session for the current fleet while `client` lasts.
    async fn follow<C: HubConnection>(&self, carrier: &Arc<FleetCarrier>, client: Arc<C>) {
        let mut state = client.state();
        let mut changes = client.changes();
        let mut fleet_changed = carrier.cut_requested.subscribe();
        loop {
            let connected = *state.borrow_and_update() == ConnectionState::Connected;
            changes.borrow_and_update();
            fleet_changed.borrow_and_update();
            if state.has_changed().is_err() || changes.has_changed().is_err() {
                return;
            }
            let mut fleet = None;
            if connected && client.has_hub() {
                // Bind a fresh cut to a fleet read made on this connection
                // epoch. If the vault can't answer, the last known fleet stands.
                if !carrier.refresh_fleet().await {
                    carrier.identity_wanted.notify_one();
                }
                let session = carrier.active().and_then(|lease| client.session(lease.id));
                if state.has_changed().unwrap_or(true) || changes.has_changed().unwrap_or(true) {
                    continue;
                }
                if let Some(session) = session {
                    fleet = Some(session.fleet.clone());
                    self.0.send_replace(Some(session));
                    carrier.recut();
                    fleet_changed.borrow_and_update();
                }
            }
            // A fleet change also invalidates the association between the
            // current connection and the fleet, even if the socket stayed up.
            loop {
                tokio::select! {
                    biased;
                    _ = state.changed() => break,
                    _ = changes.changed() => break,
                    _ = fleet_changed.changed() => {
                        if carrier.active().map(|lease| lease.id) != fleet {
                            break;
                        }
                    }
                }
            }
            self.close();
            carrier.recut();
        }
    }
}

impl FleetCarrier {
    pub(super) async fn drive_hub(self: &Arc<Self>) {
        if let Some(hub) = &self.hub {
            hub.run(self).await;
        }
    }
}

fn unavailable(error: Error) -> BucketWriteError {
    BucketWriteError::Unavailable(error.to_string())
}

fn map_cas(error: Error) -> BucketWriteError {
    match error {
        Error::KeyExists | Error::WrongLastRevision => BucketWriteError::Race,
        error => unavailable(error),
    }
}

fn map_create_or_same(outcome: CreateOutcome) -> Result<(), BucketWriteError> {
    match outcome {
        CreateOutcome::Created { .. } | CreateOutcome::AlreadyPresent { .. } => Ok(()),
        CreateOutcome::Conflict { .. } => Err(BucketWriteError::DifferentBytes),
        _ => Err(BucketWriteError::Unavailable(
            "unknown hub create outcome".into(),
        )),
    }
}

fn item_entry(item: BucketItem) -> Result<Option<BucketEntry>, Error> {
    match item {
        BucketItem::Put {
            key,
            revision,
            value,
        } => Ok(Some(BucketEntry {
            key,
            revision,
            bytes: Some(value.to_vec()),
        })),
        BucketItem::Delete { key, revision } => Ok(Some(BucketEntry {
            key,
            revision,
            bytes: None,
        })),
        BucketItem::CaughtUp => Ok(None),
        _ => Err(Error::Reply("unknown bucket watch item")),
    }
}

async fn next(
    session: &mut Session,
    watch: &mut BucketWatch,
) -> Result<Option<BucketEntry>, Error> {
    tokio::select! {
        biased;
        () = session.changed() => Err(Error::Transport("hub connection changed".into())),
        item = watch.next() => item_entry(item?),
    }
}

#[async_trait::async_trait]
impl FleetBucket for FleetHub {
    async fn put_own_result_key(
        &self,
        fleet: &str,
        link: &HubLink,
        key: &str,
        expected: Option<u64>,
        value: Option<Vec<u8>>,
    ) -> Result<(), BucketWriteError> {
        let session = self.session(fleet)?;
        if session.link != *link {
            return Err(BucketWriteError::Unavailable(
                "the hub connection changed before the write".into(),
            ));
        }
        let bucket = session.bucket(Bucket::Results);
        let write = async {
            match (expected, value) {
                (None, Some(value)) => bucket.create(key, value).await.map(drop),
                (Some(expected), Some(value)) => {
                    bucket.update(key, value, expected).await.map(drop)
                }
                (expected, None) => {
                    let read = bucket.read(key).await?;
                    if Some(read.position.revision()) != expected {
                        return Err(Error::WrongLastRevision);
                    }
                    bucket.delete_at(&read.position).await.map(drop)
                }
            }
        };
        session.request(write).await.map_err(map_cas)
    }

    fn link(&self, fleet: &str) -> Option<HubLink> {
        let session = self.session(fleet).ok()?;
        (!session.is_over()).then_some(session.link)
    }

    async fn get(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
    ) -> Result<Option<BucketEntry>, String> {
        let session = self.session(fleet).map_err(|error| error.to_string())?;
        let bucket = session.bucket(bucket);
        session
            .request(bucket.get(key))
            .await
            .map_err(|error| unavailable(error).to_string())
            .map(|entry| {
                entry.map(|entry| BucketEntry {
                    key: key.into(),
                    revision: entry.revision,
                    bytes: Some(entry.value.to_vec()),
                })
            })
    }

    async fn create_or_same(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<(), BucketWriteError> {
        let session = self.session(fleet)?;
        let bucket = session.bucket(bucket);
        map_create_or_same(
            session
                .request(bucket.create_or_same(key, bytes))
                .await
                .map_err(map_cas)?,
        )
    }

    async fn create(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<(), BucketWriteError> {
        let session = self.session(fleet)?;
        let bucket = session.bucket(bucket);
        session
            .request(bucket.create(key, bytes))
            .await
            .map(|_| ())
            .map_err(map_cas)
    }

    async fn update(
        &self,
        fleet: &str,
        bucket: Bucket,
        key: &str,
        bytes: Vec<u8>,
        expected_revision: u64,
    ) -> Result<(), BucketWriteError> {
        let session = self.session(fleet)?;
        let bucket = session.bucket(bucket);
        session
            .request(bucket.update(key, bytes, expected_revision))
            .await
            .map(|_| ())
            .map_err(map_cas)
    }

    async fn watch(&self, fleet: &str, bucket: Bucket, prefix: &str) -> Result<BucketCut, String> {
        let mut session = self.session(fleet).map_err(|error| error.to_string())?;
        let bucket = session.bucket(bucket);
        let cut = async {
            let mut watch = session
                .request(bucket.watch((!prefix.is_empty()).then_some(prefix)))
                .await?;
            let mut entries = Vec::new();
            let mut through = 0;
            // The marker separates the snapshot and live entries on one watch.
            // The greatest revision actually seen is the cut it can attest to.
            while let Some(entry) = next(&mut session, &mut watch).await? {
                through = through.max(entry.revision);
                entries.push(entry);
            }
            let changes =
                futures_util::stream::unfold(Some((session, watch)), |state| async move {
                    let (mut session, mut watch) = state?;
                    match next(&mut session, &mut watch).await {
                        Ok(Some(entry)) => Some((Ok(entry), Some((session, watch)))),
                        Ok(None) => Some((Err("hub restarted the bucket cut".into()), None)),
                        Err(error) => Some((Err(unavailable(error).to_string()), None)),
                    }
                });
            Ok::<_, Error>(BucketCut {
                through,
                entries,
                changes: Box::pin(changes),
            })
        };
        tokio::time::timeout(DEADLINE, cut)
            .await
            .unwrap_or_else(|_| {
                Err(Error::Transport(
                    "hub bucket snapshot deadline elapsed".into(),
                ))
            })
            .map_err(|error| unavailable(error).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client that has stopped for good once its senders are gone.
    struct Scripted(watch::Receiver<ConnectionState>, watch::Receiver<u64>);

    impl HubConnection for Scripted {
        fn state(&self) -> watch::Receiver<ConnectionState> {
            self.0.clone()
        }

        fn changes(&self) -> watch::Receiver<u64> {
            self.1.clone()
        }

        fn has_hub(&self) -> bool {
            false
        }

        fn session(self: &Arc<Self>, _: String) -> Option<Session> {
            None
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fleet_carrier_hub_client_is_replaced_after_a_refusal_and_after_it_ends() {
        let carrier = super::super::tests::idle_carrier();
        let sessions = Sessions(watch::Sender::new(None));
        let attempts = std::cell::RefCell::new(Vec::new());
        let mut live = Vec::new();
        let connecting = sessions.keep_connected(&carrier.0, || {
            let started = tokio::time::Instant::now();
            attempts.borrow_mut().push(started);
            let state = watch::Sender::new(ConnectionState::Reconnecting { since_unix_ms: 0 });
            let changes = watch::Sender::new(0);
            let client = Scripted(state.subscribe(), changes.subscribe());
            let result = match attempts.borrow().len() {
                1 => Err(Error::HubNotGranted),
                // The senders drop at the end of this call, so the client has
                // already stopped when it is followed.
                2 => Ok(client),
                _ => {
                    live.push((state, changes));
                    Ok(client)
                }
            };
            std::future::ready(result)
        });
        tokio::time::timeout(Duration::from_secs(3600), connecting)
            .await
            .unwrap_err();
        let attempts = attempts.into_inner();
        assert_eq!(attempts.len(), 3, "a client that lasts is not replaced");
        assert_eq!(attempts[1] - attempts[0], INITIAL_RETRY);
        assert_eq!(attempts[2] - attempts[1], INITIAL_RETRY * 2);
    }

    #[test]
    fn fleet_carrier_hub_adapter_distinguishes_cas_race_conflict_and_unavailable() {
        assert_eq!(map_cas(Error::WrongLastRevision), BucketWriteError::Race);
        assert_eq!(map_cas(Error::KeyExists), BucketWriteError::Race);
        assert!(matches!(
            map_cas(Error::Nats("missing bucket".into())),
            BucketWriteError::Unavailable(_)
        ));
        assert_eq!(
            map_create_or_same(CreateOutcome::Conflict { stored_revision: 3 }),
            Err(BucketWriteError::DifferentBytes)
        );
        assert_eq!(
            map_create_or_same(CreateOutcome::AlreadyPresent { revision: 3 }),
            Ok(())
        );
    }
}
