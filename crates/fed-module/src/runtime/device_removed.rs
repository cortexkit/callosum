//! Account-removal facts are durable before the optional local bus is contacted.

use super::{HealthState, RendezvousRuntime};
use crate::{blocking::run_blocking, paired_devices_read::DeviceRemovedEvent, store::FedStore};
use cortexkit_bus_client::{BusClient, BusClientOptions, Error as BusError, HubUnavailableReason};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

#[async_trait::async_trait]
pub(crate) trait RemovalPublisher: Send {
    async fn publish(&mut self, event: &DeviceRemovedEvent) -> Result<(), BusError>;
}

struct LocalBus {
    consumer: Arc<subc_client_rs::SubcConsumer>,
    bus: Option<BusClient>,
}

pub(crate) fn event_message(event: &DeviceRemovedEvent) -> (String, Vec<u8>) {
    (
        format!("{}:{}", event.fingerprint, event.removal_id),
        serde_json::to_vec(event).expect("removal facts contain only strings"),
    )
}

#[async_trait::async_trait]
impl RemovalPublisher for LocalBus {
    async fn publish(&mut self, event: &DeviceRemovedEvent) -> Result<(), BusError> {
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            if self.bus.is_none() {
                self.bus = Some(BusClient::connect(
                    Arc::clone(&self.consumer),
                    BusClientOptions::new("callosum")?,
                ).await?);
            }
            let (msg_id, body) = event_message(event);
            let receipt = self.bus.as_ref().unwrap()
                .publish_event("device_removed", 1, None, &msg_id, body)
                .await?;
            tracing::info!(target: "runtime", peer_id = %event.fingerprint, removal_id = %event.removal_id, duplicate = receipt.duplicate(),
                "told this computer's modules about a removed computer over the message bus");
            Ok(())
        }).await.unwrap_or_else(|_| Err(BusError::Transport("local bus publish timed out".into())));
        if result.is_err() {
            // A terminal credential refusal stops the SDK's maintenance task.
            // Reconnect rather than reusing a client whose credential is stale.
            self.bus = None;
        }
        result
    }
}

impl RendezvousRuntime {
    pub fn spawn_device_removed_publisher(&self) -> tokio::task::JoinHandle<()> {
        let store = Arc::clone(&self.shared.store);
        let consumer = self.shared.dispatch.bus_consumer();
        let shutdown = self.shared.shutdown.clone();
        let health = Arc::clone(&self.shared.health);
        tokio::spawn(async move {
            if let Some(consumer) = consumer {
                run(
                    store,
                    HealthNotingPublisher {
                        inner: LocalBus {
                            consumer,
                            bus: None,
                        },
                        health,
                    },
                    shutdown,
                )
                .await;
            }
        })
    }
}

/// Notes every bus attempt in health, without changing what the publisher
/// does. An empty outbox attempts nothing, so it notes nothing. The error
/// text stays in the publisher's log; health carries only fixed codes.
struct HealthNotingPublisher<P> {
    inner: P,
    health: Arc<HealthState>,
}

#[async_trait::async_trait]
impl<P> RemovalPublisher for HealthNotingPublisher<P>
where
    P: RemovalPublisher + Send,
{
    async fn publish(&mut self, event: &DeviceRemovedEvent) -> Result<(), BusError> {
        let outcome = self.inner.publish(event).await;
        match outcome {
            Ok(()) => self.health.note_bus_publish_succeeded(),
            Err(BusError::HubUnavailable(HubUnavailableReason::NotSetUp)) => {
                self.health.note_bus_not_set_up();
            }
            Err(_) => self.health.note_bus_publish_failed(),
        }
        outcome
    }
}

pub(crate) async fn drain(
    store: &Arc<FedStore>,
    publisher: &mut impl RemovalPublisher,
) -> Result<usize, String> {
    let reading = Arc::clone(store);
    let rows = run_blocking("device removal outbox read", move || {
        reading.device_removed_outbox()
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())?;
    let count = rows.len();
    for event in rows {
        publisher
            .publish(&event)
            .await
            .map_err(|error| error.to_string())?;
        let writing = Arc::clone(store);
        run_blocking("device removal outbox ack", move || {
            writing.device_removed_acked(&event)
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
    }
    Ok(count)
}

pub(crate) async fn run(
    store: Arc<FedStore>,
    mut publisher: impl RemovalPublisher,
    shutdown: CancellationToken,
) {
    let mut changes = store.management_signals.device_removed_changes();
    let mut backoff = Duration::from_secs(1);
    let mut warned = false;
    loop {
        // Mark revisions before reading so a commit during the drain remains
        // unseen and wakes the next read instead of waiting for the backstop.
        changes.borrow_and_update();
        let result = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            result = drain(&store, &mut publisher) => result,
        };
        let delay = match result {
            Ok(count) => {
                backoff = Duration::from_secs(1);
                if count == 64 {
                    continue;
                }
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    _ = changes.changed() => {},
                    // Another process cannot bump this store handle's revision.
                    () = tokio::time::sleep(Duration::from_secs(60)) => {},
                }
                continue;
            }
            Err(error) => {
                if !warned {
                    tracing::warn!(target: "runtime", %error,
                        "device removal bus delivery unavailable; retaining outbox and retrying");
                    warned = true;
                }
                let delay = backoff;
                backoff = (backoff * 2).min(Duration::from_secs(60));
                delay
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(delay) => {}
        }
    }
}

#[cfg(test)]
#[path = "device_removed_tests.rs"]
mod device_removed_tests;
