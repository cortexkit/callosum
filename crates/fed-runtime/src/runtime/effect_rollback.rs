use super::*;

/// A separate task asks the service to drain and restart the main module, not
/// the provider registration that forwarded the call. An open session keeps
/// the effect incarnation and ledger epoch it announced at hello.
pub fn watch(
    handle: &ModuleHandle,
    store: &Arc<FedStore>,
    shutdown: &CancellationToken,
) -> Arc<Notify> {
    let evidence = Arc::new(Notify::new());
    tokio::spawn(watch_evidence(
        Arc::clone(&evidence),
        handle.clone(),
        Arc::clone(store),
        shutdown.clone(),
    ));
    evidence
}

pub(super) async fn watch_evidence(
    evidence: Arc<Notify>,
    handle: ModuleHandle,
    store: Arc<FedStore>,
    shutdown: CancellationToken,
) {
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            () = evidence.notified() => {}
        }
        attempt(&store, &handle).await;
    }
}

pub(super) async fn attempt(store: &Arc<FedStore>, handle: &ModuleHandle) {
    let store = Arc::clone(store);
    let reserved = run_blocking("effect rollback restart limit", move || {
        store.reserve_effect_rollback_restart(fed_core::time::now_ms())
    })
    .await;
    match reserved {
        Ok(Ok(true)) => {
            tracing::warn!(target: "runtime",
                "this computer's effect numbers were already used, for example because a virtual machine was put back to an earlier state; Connected Devices is asking to restart to begin a new series");
            // An older service may not support this request. A refusal or an
            // unsupported request must leave the running module alone.
            let _ = handle.restart_self("store_rolled_back").await;
        }
        Ok(Err(error)) => tracing::warn!(target: "runtime", %error,
            "could not save the restart limit; Connected Devices will not request a restart"),
        Ok(Ok(false)) | Err(_) => {}
    }
}

pub(super) fn refusal(terminal: &OutboundTerminal) -> bool {
    terminal.kind == CallFrameKind::Error
        && !terminal.binary
        && !terminal.body_omitted
        && serde_json::from_slice::<subc_protocol::ErrorBody>(&terminal.body).is_ok_and(|error| {
            matches!(
                error.code.as_str(),
                "fed_claim_mismatch" | "fed_duplicate_effect"
            )
        })
}
