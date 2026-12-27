use super::*;
use fed_core::{catalog::CatalogError, session::SessionSendError};

/// Only an error that comes before the request is queued, or the computer's
/// own proof, may say that a change didn't run.
#[tokio::test]
async fn an_error_says_that_a_change_did_not_run_only_when_that_is_certain() {
    use CoordinatorError as C;
    use MutationVerdict::{DidNotRun, Unknown};
    use OriginCallError as E;

    let effect = EffectRef {
        incarnation: ORIGIN_INCARNATION.into(),
        seq: 1,
    };
    let task = tokio::spawn(std::future::pending::<()>());
    task.abort();
    let cancelled = task.await.unwrap_err();
    for (error, expected) in [
        (E::CatalogNotReady, DidNotRun),
        (E::InvalidCatalog(CatalogError::MissingModules), DidNotRun),
        (E::MutationRequired, DidNotRun),
        (E::NotMutating, DidNotRun),
        (E::SurfaceUnsupported, DidNotRun),
        (E::FramingUnsupported, DidNotRun),
        (E::InvalidHead, DidNotRun),
        (E::PayloadUnsupported, DidNotRun),
        (E::PayloadTooLarge, DidNotRun),
        (E::BodyTooLarge, DidNotRun),
        (E::InvalidDeadline, DidNotRun),
        (E::Deadline, DidNotRun),
        (E::SessionClosed, DidNotRun),
        (E::NotSent, DidNotRun),
        (E::StateUnavailable, Unknown),
        (
            E::OutcomeUnknown {
                effect: effect.clone(),
                cause: UnknownCause::ConnectionEnded,
                may_have_effects: true,
                reason: "lost".into(),
            },
            Unknown,
        ),
        (E::BodyOmitted, Unknown),
        (E::Ambiguous, Unknown),
        (C::Stopped.into(), DidNotRun),
        (C::EffectsUnsupported.into(), DidNotRun),
        (C::RecoveryRequired.into(), DidNotRun),
        (C::SessionReplaced.into(), DidNotRun),
        (C::WriteTimedOut.into(), DidNotRun),
        (C::Send(SessionSendError::Closed).into(), DidNotRun),
        (
            C::Terminal(crate::renewal::TerminalReason::Revoked).into(),
            Unknown,
        ),
        (C::TaskFailed(cancelled).into(), Unknown),
        (C::Store(StoreError::Unsupported).into(), Unknown),
        (C::FeatureDowngrade.into(), Unknown),
        (C::Recovery(ReconcileResult::SessionClosed).into(), Unknown),
        (C::SettlementConflict.into(), Unknown),
        (C::InvalidMutationState.into(), Unknown),
        (
            C::NonSettling {
                code: "fed_deadline".into(),
                message: String::new(),
            }
            .into(),
            Unknown,
        ),
        (C::LaneUnavailable.into(), Unknown),
    ] {
        assert_eq!(error.verdict(), expected, "{error:?}");
    }

    let target = crate::CauseTarget::new("work", None);
    for (may_have_effects, marker) in [(true, Some("yes")), (false, None)] {
        let ended = |cause| E::OutcomeUnknown {
            effect: effect.clone(),
            cause,
            may_have_effects,
            reason: "irrelevant".into(),
        };
        let answer = ended(UnknownCause::AnswerLeftOut).cause(&target).unwrap();
        assert_eq!(answer.code, "too_large");
        assert_eq!(
            answer
                .started
                .as_ref()
                .map(fed_core::causes::Started::as_str),
            marker
        );
        assert!(ended(UnknownCause::Stopped).cause(&target).is_none());
    }
    let omitted = E::BodyOmitted.cause(&target).unwrap();
    assert_eq!(omitted.code, "too_large");
    assert!(omitted.started.is_none());
}
