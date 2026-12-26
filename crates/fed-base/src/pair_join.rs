//! Where the enrollment state table keeps a join by an account machine key.

/// Kept in the enrollment state table: the staged push-seal key, and once proofs were made,
/// what they were made for.
pub const ATTEMPT_FIELD: &str = "pair_join_attempt";

/// Kept in the enrollment state table: how the last join ended, so `status` answers for
/// that join after its pending record is gone, and only for it.
pub const RESULT_FIELD: &str = "pair_join_result";
