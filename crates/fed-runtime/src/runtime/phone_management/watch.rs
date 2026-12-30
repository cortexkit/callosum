use super::{page::Page, PhoneManagement, WATCH};
use crate::devices_watch::{ChangeSignals, NOTICE_INTERVAL};
use crate::subscription::{ModuleWatch, ModuleWatchEnd};
use fed_core::profile::Peer;
use tokio::time::Instant;

impl PhoneManagement {
    pub(crate) fn watch_refusal(&self) -> Result<(), &'static str> {
        if let Some(code) = self.admission.session_refusal(&self.session_authority) {
            return Err(code);
        }
        self.proof_is_live().then_some(()).ok_or("fed_not_exposed")
    }

    pub(crate) async fn open_watch(
        &self,
        peer: &Peer,
        params: &[u8],
    ) -> Result<Box<dyn ModuleWatch>, &'static str> {
        let admitted = self.admitted().await;
        // A session fenced during the durable lookup keeps its session code.
        self.admission.subscription_recheck(
            peer,
            crate::consent_key::MODULE,
            WATCH,
            &self.session_authority,
        )?;
        if !admitted || !self.proof_is_live() {
            return Err("fed_not_exposed");
        }
        if !params.is_empty()
            && !fed_core::strict_json::parse(params)
                .is_ok_and(|value| super::super::declared_operations::empty_params(&value))
        {
            return Err("fed_bad_request");
        }

        let management = &self.shared.store.management_signals;
        let mut changes = ChangeSignals::default()
            .with(management.subscribe_pairing())
            .with(management.subscribe_durable_roster())
            .with(management.device_configuration_changes())
            .with(management.subscribe_shared_permissions())
            .with(management.subscribe_hub())
            .with(management.subscribe_introductions())
            .with(self.shared.health.subscribe_remote_providers());
        if let Some(settings) = &self.shared.settings {
            changes = changes.with(settings.clone());
        }
        Ok(Box::new(PageWatch {
            session: self.clone(),
            changes,
            last_read: None,
            previous: None,
            ended: None,
        }))
    }
}

struct PageWatch {
    session: PhoneManagement,
    changes: ChangeSignals,
    last_read: Option<Instant>,
    previous: Option<Page>,
    ended: Option<ModuleWatchEnd>,
}

#[async_trait::async_trait]
impl ModuleWatch for PageWatch {
    fn unsubscribe(&mut self) {
        self.ended = Some(ModuleWatchEnd::Completed);
    }

    async fn next(&mut self) -> Option<Vec<u8>> {
        while self.ended.is_none() {
            if let Some(read_at) = self.last_read {
                // Health contact, account credentials and writes by another
                // process need the local device inventory's one-second backstop.
                self.changes
                    .wait_to_refresh(read_at, NOTICE_INTERVAL, NOTICE_INTERVAL)
                    .await;
            }
            if self.session.watch_refusal().is_err() {
                self.ended = Some(ModuleWatchEnd::Revoked);
                break;
            }
            self.changes.mark_seen();
            let page = self.session.read_page(true).await;
            self.last_read = Some(Instant::now());
            if self.session.watch_refusal().is_err() {
                self.ended = Some(ModuleWatchEnd::Revoked);
                break;
            }
            match page {
                Ok(page)
                    if self
                        .previous
                        .as_ref()
                        .is_none_or(|old| !page.same_view(old)) =>
                {
                    let body = page.body();
                    self.previous = Some(page);
                    return Some(body);
                }
                Ok(_) => {}
                Err("fed_not_exposed" | "fed_session_closed") => {
                    self.ended = Some(ModuleWatchEnd::Revoked);
                }
                Err(_) => {
                    self.ended = Some(ModuleWatchEnd::Lost("computer page unavailable".into()));
                }
            }
        }
        None
    }

    async fn closed(&mut self) -> ModuleWatchEnd {
        self.ended.take().unwrap_or(ModuleWatchEnd::Completed)
    }
}
