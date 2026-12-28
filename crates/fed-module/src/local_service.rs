//! Calls to the CortexKit service of this computer that need its registered
//! module connection.

use fed_module::replacement::{CopyService, CopyServiceError};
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
