//! Where the enrollment state table keeps a join by an account machine key.

/// Kept in the enrollment state table: the staged push-seal key, and once proofs were made,
/// what they were made for.
pub const ATTEMPT_FIELD: &str = "pair_join_attempt";

/// Kept in the enrollment state table: how the last join ended, so `status` answers for
/// that join after its pending record is gone, and only for it.
pub const RESULT_FIELD: &str = "pair_join_result";

/// Local confirmation, progress, or completed receipt for taking this computer out.
pub const LEAVE_FIELD: &str = "join_leave";

/// Changes on a new sign-in, not on token renewal or sign-out. Leave must be able to
/// resume after sign-out without reusing the confirmation for a later sign-in.
pub const LEAVE_SIGN_IN_FIELD: &str = "join_leave_sign_in";
