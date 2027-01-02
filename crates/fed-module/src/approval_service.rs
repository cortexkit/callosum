//! Only the service connection that requested the answer can receive its proof.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_runtime::{
    approvers::Approvers, consent_key::LiveApproverOffers, consent_statement::VerifiedProof,
};
use subc_protocol::approver::{ApprovalProof, ApproverKey};

pub(super) struct Offers(pub std::sync::Arc<Approvers>);

#[async_trait::async_trait]
impl LiveApproverOffers for Offers {
    async fn before_registration(&self) -> bool {
        self.0.before_registration().await
    }
    async fn offer_live(
        &self,
        device: ApproverKey,
        added_by: Option<fed_core::identity::PublicKey>,
        live: &(dyn Fn() -> bool + Send + Sync),
    ) {
        // The local registration already committed. A failed offer cannot undo it
        // and must not be reconstructed from the stored key on a later connection.
        if self.0.offer(device, added_by, live).await.is_err() && live() {
            tracing::debug!(target: "consent", "the service did not accept the approval key offer");
        }
    }
    async fn standing(&self, key: &str, device: Option<&str>) -> Option<&'static str> {
        self.0.standing(key, device).await
    }
}

pub(super) fn proof(supported: bool, verified: Option<VerifiedProof>) -> Option<ApprovalProof> {
    if !supported {
        return None;
    }
    let verified = verified?;
    Some(ApprovalProof::new(
        URL_SAFE_NO_PAD.encode(verified.statement),
        URL_SAFE_NO_PAD.encode(verified.signature),
        hex::encode(verified.key_sha256),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_the_services_approver_placement_samples() {
        use subc_protocol::approver::{
            ApproverAlg, ApproverListChange, OfferRequest, PlaceRequest,
        };
        use subc_protocol::{approver::ApproverKind, session::OperatorConfirmRequest};
        let adder = "a1".repeat(32);
        let place = PlaceRequest::new(adder.clone(), vec!["phone".into(), "app".into()]);
        let device = ApproverKey::paired(
            ApproverKind::PairedDesktop,
            ApproverAlg::P256,
            URL_SAFE_NO_PAD.encode([&[4][..], &[0x11; 64]].concat()),
            "b2".repeat(32),
            "7f3a9c01:9".into(),
            Some("Example laptop".into()),
        );
        let offer = OfferRequest::new(device).with_added_by(adder);
        let mut confirm = OperatorConfirmRequest::new("Show a code to add this computer?", 4, 2);
        confirm.approver_list = Some(ApproverListChange::PlaceAdder);
        for (sample, request) in [
            (
                include_str!("../tests/fixtures/approver-v1/place.json"),
                serde_json::to_value(place),
            ),
            (
                include_str!("../tests/fixtures/approver-v1/offer-added-by.json"),
                serde_json::to_value(offer),
            ),
            (
                include_str!("../tests/fixtures/approver-v1/confirm-place-adder.json"),
                serde_json::to_value(confirm),
            ),
        ] {
            assert_eq!(
                request.unwrap(),
                serde_json::from_str::<serde_json::Value>(sample).unwrap()
            );
        }
    }

    #[test]
    fn proof_matches_the_service_sample_only_on_supported_connections() {
        // The service's approver-v1-v1.0 proof.json shows the encoding, not a valid signature.
        let sample = || VerifiedProof {
            statement: br#"{"v":"ck-config-consent/v3"}"#.to_vec(),
            signature: vec![0x30, 0x45, 0x02, 0x21],
            key_sha256: [0x3c; 32],
        };
        assert!(proof(false, Some(sample())).is_none());
        assert!(proof(true, None).is_none());
        let expected: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/approver-v1/proof.json")).unwrap();
        assert_eq!(
            serde_json::to_value(proof(true, Some(sample())).unwrap()).unwrap(),
            expected
        );
    }
}
