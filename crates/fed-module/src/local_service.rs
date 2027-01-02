//! Calls to the CortexKit service of this computer that need its registered
//! module connection.

use fed_module::replacement::{CopyService, CopyServiceError};
use fed_runtime::computer_read::{ComputerService, ReadError};
use fed_runtime::computer_update::{AcceptRequest, StartRequest, UpdateService, WithdrawRequest};
use fed_runtime::computers_seen::{ComputersSeen, ComputersSeenService, SeenError};
use fed_runtime::restore_status::{RestoreService, ServiceError, StatusStream};
use serde_json::Value;
use subc_client_rs::{ModuleHandle, ScopeCallError};

/// The refusal of a service that is too old to know an operation.
const UNKNOWN_CONTROL_OP: &str = "unknown_control_op";

pub struct LocalService(pub ModuleHandle);

fn restore_error(error: ScopeCallError) -> ServiceError {
    match error {
        // A service from before restore runs doesn't know the operations.
        ScopeCallError::Refused {
            code,
            message,
            detail,
        } if code != UNKNOWN_CONTROL_OP => ServiceError::Refused {
            code,
            message,
            detail,
        },
        _ => ServiceError::NotReady,
    }
}

#[async_trait::async_trait]
impl RestoreService for LocalService {
    async fn restore_status(&self) -> Result<Value, ServiceError> {
        self.0.restore_status().await.map_err(restore_error)
    }

    async fn restore_watch(&self) -> Result<StatusStream, ServiceError> {
        let feed = self.0.restore_watch().await.map_err(restore_error)?;
        Ok(Box::pin(futures_util::stream::unfold(
            feed,
            |mut feed| async {
                // A feed that ends with an error is over as well: the app
                // subscribes again and gets the state of that moment.
                let status = feed.next().await.ok().flatten()?;
                Some((status, feed))
            },
        )))
    }

    async fn restore_todo(&self, id: &str, done: bool) -> Result<(), ServiceError> {
        self.0
            .restore_todo(id, done)
            .await
            .map(drop)
            .map_err(restore_error)
    }
}

fn read_error(error: ScopeCallError) -> ReadError {
    if error.code() == Some(UNKNOWN_CONTROL_OP) {
        ReadError::TooOld
    } else {
        ReadError::Service(restore_error(error))
    }
}

#[async_trait::async_trait]
impl ComputerService for LocalService {
    async fn computer_read(&self) -> Result<Value, ReadError> {
        self.0.computer_read().await.map_err(read_error)
    }

    async fn computer_watch(&self) -> Result<StatusStream, ReadError> {
        let mut feed = self.0.computer_watch().await.map_err(read_error)?;
        // The service sends the present state at once. A service from before this watch takes
        // the request, too, and refuses it only in place of that first state.
        let first = feed.next().await.map_err(read_error)?;
        let first = first.ok_or(ReadError::Service(ServiceError::NotReady))?;
        Ok(Box::pin(futures_util::stream::unfold(
            (Some(first), feed),
            |(first, mut feed)| async {
                let computer = match first {
                    Some(first) => first,
                    // As with the restore's feed, any end is an end.
                    None => feed.next().await.ok().flatten()?,
                };
                Some((computer, (None, feed)))
            },
        )))
    }

    async fn computer_notes(&self, part: &str) -> Result<Value, ReadError> {
        self.0.computer_notes(part).await.map_err(read_error)
    }
}

/// Passes the service's refusals on. `computer_update` answers the device `service_too_old`
/// for one that doesn't know the operation.
fn update_error(error: ScopeCallError) -> ServiceError {
    match error {
        ScopeCallError::Refused {
            code,
            message,
            detail,
        } => ServiceError::Refused {
            code,
            message,
            detail,
        },
        // CortexKit 0.25.81 knows the operations, but it doesn't refuse an approval that comes
        // after its withdrawal. The library counts it as too old for them, like one without them.
        ScopeCallError::NotSupported { .. } => ServiceError::Refused {
            code: UNKNOWN_CONTROL_OP.to_owned(),
            message: error.to_string(),
            detail: None,
        },
        _ => ServiceError::NotReady,
    }
}

fn update_answer<T: serde::Serialize>(
    answer: Result<T, ScopeCallError>,
) -> Result<Value, ServiceError> {
    let answer = answer.map_err(update_error)?;
    serde_json::to_value(answer).map_err(|_| ServiceError::NotReady)
}

#[async_trait::async_trait]
impl UpdateService for LocalService {
    async fn accept(&self, request: AcceptRequest<'_>) -> Result<Value, ServiceError> {
        let AcceptRequest {
            device,
            pairing_id,
            plan_digest,
            approval,
        } = request;
        let call = self.0.updates_accept(
            device,
            pairing_id,
            plan_digest,
            approval.statement,
            approval.signature,
        );
        update_answer(call.await)
    }

    async fn start(&self, request: StartRequest<'_>) -> Result<Value, ServiceError> {
        let call = self
            .0
            .updates_start(request.device, request.pairing_id, request.plan_digest);
        update_answer(call.await)
    }

    async fn withdraw(&self, request: WithdrawRequest<'_>) -> Result<Value, ServiceError> {
        let (device, plan_digest) = (request.device, request.plan_digest);
        update_answer(match request.issued_at_ms {
            Some(time) => self.0.updates_withdraw_at(device, plan_digest, time).await,
            None => self.0.updates_withdraw(device, plan_digest).await,
        })
    }
}

fn copy_error(error: ScopeCallError) -> CopyServiceError {
    if error.code() == Some(subc_control::machine::MACHINE_STATE_CHANGED) {
        CopyServiceError::Superseded
    } else {
        CopyServiceError::Unanswered(error.to_string())
    }
}

#[async_trait::async_trait]
impl CopyService for LocalService {
    async fn replaced(&self, at_ms: u64, same_key: bool) -> Result<(), CopyServiceError> {
        self.0
            .machine_replaced(at_ms, same_key)
            .await
            .map_err(copy_error)
    }

    async fn account_told(&self, counts_since_ms: u64) -> Result<(), CopyServiceError> {
        self.0
            .machine_account_told(counts_since_ms)
            .await
            .map_err(copy_error)
    }
}

fn seen_error(error: ScopeCallError) -> SeenError {
    match error {
        ScopeCallError::Refused { code, .. } => SeenError::Refused(code),
        other => SeenError::Unanswered(other.to_string()),
    }
}

#[async_trait::async_trait]
impl ComputersSeenService for LocalService {
    async fn computers_seen(&self, seen: &ComputersSeen) -> Result<(), SeenError> {
        self.0
            .restore_computers_seen(seen.account_id.clone(), seen.computers.clone())
            .await
            .map_err(seen_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(code: &str) -> ScopeCallError {
        ScopeCallError::Refused {
            code: code.into(),
            message: "text".into(),
            detail: Some(serde_json::json!({"reason": "x"})),
        }
    }

    #[test]
    fn an_older_service_and_a_lost_answer_are_not_ready_and_a_refusal_keeps_its_words() {
        for error in [
            refused(UNKNOWN_CONTROL_OP),
            ScopeCallError::Timeout,
            ScopeCallError::ConnectionClosed,
        ] {
            assert!(matches!(restore_error(error), ServiceError::NotReady));
        }
        let ServiceError::Refused {
            code,
            message,
            detail,
        } = restore_error(refused("run_unknown"))
        else {
            panic!("the refusal was lost");
        };
        assert_eq!((code.as_str(), message.as_str()), ("run_unknown", "text"));
        assert_eq!(detail.unwrap()["reason"], "x");
    }

    #[test]
    fn a_service_from_before_the_read_is_too_old_and_other_ends_are_not() {
        assert!(matches!(
            read_error(refused(UNKNOWN_CONTROL_OP)),
            ReadError::TooOld
        ));
        assert!(matches!(
            read_error(ScopeCallError::Timeout),
            ReadError::Service(ServiceError::NotReady)
        ));
        assert!(matches!(
            read_error(refused("no_update")),
            ReadError::Service(ServiceError::Refused { code, .. }) if code == "no_update"
        ));
    }

    #[test]
    fn an_update_keeps_every_refusal_of_the_service() {
        for code in [UNKNOWN_CONTROL_OP, "plan_stale"] {
            let ServiceError::Refused { code: kept, .. } = update_error(refused(code)) else {
                panic!("the refusal was lost");
            };
            assert_eq!(kept, code);
        }
        let old = update_error(ScopeCallError::NotSupported {
            op: "updates.start",
        });
        assert!(matches!(old, ServiceError::Refused { code, .. } if code == UNKNOWN_CONTROL_OP));
        assert!(matches!(
            update_error(ScopeCallError::Timeout),
            ServiceError::NotReady
        ));
    }

    #[test]
    fn only_a_newer_decision_ends_the_report() {
        assert!(matches!(
            copy_error(refused(subc_control::machine::MACHINE_STATE_CHANGED)),
            CopyServiceError::Superseded
        ));
        for error in [refused("machine_unavailable"), ScopeCallError::Timeout] {
            assert!(matches!(copy_error(error), CopyServiceError::Unanswered(_)));
        }
    }
}
