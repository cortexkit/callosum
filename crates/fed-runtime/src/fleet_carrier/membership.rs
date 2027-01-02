use std::{collections::BTreeMap, sync::Arc, time::Duration};

use serde::{de::Error as _, Deserialize, Deserializer};
use serde_json::Value;
use tokio::{sync::watch, time::MissedTickBehavior};

use super::{protocol::id_hex, reading::HourlyWarning, CALL_TIMEOUT};
use crate::subc::{ConsumerDispatchShared, LocalManagementCall};

pub(crate) const ENTORHINAL_MODULE: &str = "entorhinal";
const MEMBERS_REFRESH: Duration = Duration::from_secs(300);

pub(super) struct HubProjection<'a> {
    pub spki_sha256: Option<&'a str>,
}

impl<'a> From<&'a Value> for HubProjection<'a> {
    fn from(body: &'a Value) -> Self {
        Self {
            spki_sha256: body["hub"]["spki_sha256"].as_str(),
        }
    }
}

pub(super) fn view_matches_hub(installed_hub_id: &str, hub: &HubProjection<'_>) -> bool {
    id_hex(installed_hub_id, 64) && hub.spki_sha256 == Some(installed_hub_id)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct HubMembers {
    pub installed_hub_id: Option<String>,
    pub members: BTreeMap<String, Member>,
    pub stale: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(super) struct Member {
    pub removed: bool,
    pub key: MemberKey,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(super) struct MemberKey {
    #[serde(rename = "pub")]
    pub current: Option<PublicKey>,
    pub history: Vec<HistoricalKey>,
}

// Entorhinal and hello use different version identifiers for the same key.
// Compare the public bytes, never the version identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PublicKey(pub [u8; 32]);

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let hex = String::deserialize(decoder)?;
        let mut bytes = [0; 32];
        hex::decode_to_slice(hex, &mut bytes).map_err(D::Error::custom)?;
        Ok(Self(bytes))
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(super) struct HistoricalKey {
    #[serde(rename = "pub")]
    pub key: PublicKey,
}

impl HubMembers {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Reply {
            result: Value,
        }

        #[derive(Deserialize)]
        struct Snapshot {
            installed_hub_id: Option<String>,
            members: Vec<Row>,
            stale: bool,
        }

        #[derive(Deserialize)]
        struct Row {
            machine_id: String,
            #[serde(flatten)]
            member: Member,
        }

        let reply: Reply = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        if reply.result.get("error").is_some() {
            return Err("hub.members did not return a membership snapshot".into());
        }
        let snapshot: Snapshot =
            serde_json::from_value(reply.result).map_err(|error| error.to_string())?;
        let mut members = BTreeMap::new();
        for row in snapshot.members {
            if members.insert(row.machine_id, row.member).is_some() {
                return Err("hub.members returned duplicate machine IDs".into());
            }
        }
        Ok(Self {
            installed_hub_id: snapshot.installed_hub_id,
            members,
            stale: snapshot.stale,
        })
    }
}

#[async_trait::async_trait]
pub(super) trait HubMembersSource: Send + Sync {
    async fn read_hub_members(&self) -> Result<HubMembers, String>;
}

#[async_trait::async_trait]
impl HubMembersSource for ConsumerDispatchShared {
    async fn read_hub_members(&self) -> Result<HubMembers, String> {
        let reply = self
            .call_management(
                ENTORHINAL_MODULE,
                br#"{"method":"hub.members","params":{}}"#.to_vec(),
                CALL_TIMEOUT,
            )
            .await?;
        HubMembers::decode(&reply)
    }
}

pub(super) struct Membership {
    source: Arc<dyn HubMembersSource>,
    catalog: crate::subc::CatalogRegistration,
    view: watch::Sender<Option<Arc<HubMembers>>>,
    unread: HourlyWarning,
}

impl Membership {
    pub(super) fn new(
        source: Arc<dyn HubMembersSource>,
        catalog: crate::subc::CatalogRegistration,
    ) -> Self {
        Self {
            source,
            catalog,
            view: watch::Sender::new(None),
            unread: HourlyWarning::default(),
        }
    }

    pub(super) fn changes(&self) -> watch::Receiver<Option<Arc<HubMembers>>> {
        self.view.subscribe()
    }

    pub(super) fn view_for_hub(
        &self,
        matches_current_hub: impl FnOnce(&str) -> bool,
    ) -> Option<Arc<HubMembers>> {
        let view = self.view.borrow().clone()?;
        matches_current_hub(view.installed_hub_id.as_deref()?).then_some(view)
    }

    pub(super) async fn refresh(&self) {
        // An unavailable module or unusable reply is not a membership change.
        match self.source.read_hub_members().await {
            Ok(next) => {
                self.view.send_if_modified(|previous| {
                    if previous.as_deref() == Some(&next) {
                        return false;
                    }
                    *previous = Some(Arc::new(next));
                    true
                });
            }
            // A computer without this module has no list to read, which is no fault.
            Err(error) if self.catalog.borrow().is_some() && self.unread.is_due() => {
                tracing::warn!(target: "runtime", %error, "could not read which computers belong to the main computer; keeping the last list and trying again");
            }
            Err(_) => {}
        }
    }

    pub(super) async fn run(&self) {
        let mut catalog = self.catalog.clone();
        catalog.borrow_and_update();
        let mut periodic = tokio::time::interval_at(
            tokio::time::Instant::now() + MEMBERS_REFRESH,
            MEMBERS_REFRESH,
        );
        periodic.set_missed_tick_behavior(MissedTickBehavior::Delay);
        self.refresh().await;
        loop {
            tokio::select! {
                _ = periodic.tick() => {},
                Ok(()) = catalog.changed() => {},
            }
            self.refresh().await;
        }
    }
}
