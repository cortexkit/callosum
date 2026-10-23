//! Session arbitration reads connection attempt ids in the one spelling the
//! hello accepts: 32 lowercase hex characters.

use super::*;

fn candidate(attempt_id: &str) -> SessionCandidate {
    SessionCandidate {
        connection_attempt_id_hex: Some(attempt_id.to_string()),
        initiator_pubkey: PublicKey::from_hex(&"22".repeat(32)).unwrap(),
    }
}

#[test]
fn an_uppercase_attempt_id_is_refused() {
    let lower = candidate(&"0a".repeat(16));
    let upper = candidate(&"0A".repeat(16));
    assert_eq!(
        choose_session_winner(&lower, &upper),
        Err(PolicyError::InvalidAttemptId),
        "an uppercase attempt id must be refused"
    );
    assert_eq!(
        choose_session_winner(&upper, &lower),
        Err(PolicyError::InvalidAttemptId)
    );
}

#[test]
fn lowercase_attempt_ids_still_decide_the_winner() {
    let first = candidate(&"0a".repeat(16));
    let second = candidate(&"0b".repeat(16));
    assert_eq!(
        choose_session_winner(&first, &second),
        Ok(SessionWinner::First)
    );
    assert_eq!(
        choose_session_winner(&second, &first),
        Ok(SessionWinner::Second)
    );
}
