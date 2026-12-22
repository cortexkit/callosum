use std::{future::Future, sync::Arc, time::Duration};

use cortexkit_bus_client::{
    BucketItem, BucketWatch, BusClientOptions, ConnectionState, CreateOutcome, Error, HubBucket,
    HubClient,
};
use tokio::sync::watch;

use super::{Bucket, BucketCut, BucketEntry, BucketWriteError, FleetBucket, FleetCarrier};

const DEADLINE: Duration = Duration::from_secs(10);
const INITIAL_RETRY: Duration = Duration::from_secs(30);

pub(super) struct FleetHub {
    consumer: Arc<subc_client_rs::SubcConsumer>,
    session: watch::Sender<Option<Session>>,
}

#[derive(Clone)]
struct Session {
    client: Arc<HubClient>,
    state: watch::Receiver<ConnectionState>,
    changes: watch::Receiver<u64>,
    fleet: String,
}

impl Session {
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
            session: watch::Sender::new(None),
        }
    }

    fn session(&self, fleet: &str) -> Result<Session, BucketWriteError> {
        self.session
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
        self.session.send_replace(None);
    }

    async fn run(&self, carrier: &Arc<FleetCarrier>) {
        let Ok(opts) = BusClientOptions::new("callosum") else {
            return;
        };
        let client = loop {
            // The SDK handles retries once a client exists, not an initial refusal.
            match HubClient::connect(self.consumer.clone(), opts.clone()).await {
                Ok(client) => break Arc::new(client),
                Err(Error::HubNotGranted) => return,
                Err(error) => {
                    tracing::debug!(target: "runtime", %error, "fleet records hub connection unavailable")
                }
            }
            tokio::time::sleep(INITIAL_RETRY).await;
        };
        let mut state = client.connection_state();
        let mut changes = client.connection_changes();
        let mut fleet_changed = carrier.cut_requested.subscribe();
        loop {
            let connected = *state.borrow_and_update() == ConnectionState::Connected;
            changes.borrow_and_update();
            fleet_changed.borrow_and_update();
            if changes.has_changed().is_err() {
                return;
            }
            let mut session = Session {
                client: client.clone(),
                state: state.clone(),
                changes: changes.clone(),
                fleet: String::new(),
            };
            if connected && client.hub().is_some() {
                // Bind a fresh cut to a fleet read made on this connection epoch.
                if !carrier.refresh_fleet().await {
                    carrier.identity_retry.notify_one();
                }
                if session.state.has_changed().unwrap_or(true)
                    || session.changes.has_changed().unwrap_or(true)
                {
                    continue;
                }
                if let Some(lease) = carrier.active() {
                    session.fleet = lease.id;
                    self.session.send_replace(Some(session.clone()));
                    carrier.recut();
                    fleet_changed.borrow_and_update();
                }
            }
            // A fleet change also invalidates the association between the
            // current connection and the fleet, even if the socket stayed up.
            loop {
                tokio::select! {
                    biased;
                    () = session.changed() => break,
                    _ = fleet_changed.changed() => {
                        if carrier.active().map(|lease| lease.id).as_deref()
                            != (!session.fleet.is_empty()).then_some(session.fleet.as_str())
                        {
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
