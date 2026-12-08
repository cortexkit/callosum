//! Closed signed control notices and receipt-only acknowledgements.

use serde::{Deserialize, Serialize};

use super::{
    account_deletion::{DeletionState, DeletionView},
    approval_wire::{EnrollmentView, MergeView, RemovalView},
    device_approval::{PositiveDecimal, Ulid},
    ClientMessage, DecimalString, MessageError, SignedPayload,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeFamily {
    Approval,
    Removal,
    Merge,
    AccountDeletion,
}

impl NoticeFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Removal => "removal",
            Self::Merge => "merge",
            Self::AccountDeletion => "account_deletion",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct NoticeContext<'a> {
    pub family: NoticeFamily,
    pub notice_id: &'a str,
    pub operation_id: &'a str,
    pub state_version: &'a str,
    pub resolved: bool,
}

fn validation(error: String) -> MessageError {
    MessageError::Validation(error)
}

fn validate_context(context: NoticeContext<'_>, seq: &DecimalString) -> Result<(), MessageError> {
    context
        .notice_id
        .parse::<Ulid>()
        .map_err(|e| validation(e.to_string()))?;
    context
        .operation_id
        .parse::<Ulid>()
        .map_err(|e| validation(e.to_string()))?;
    context
        .state_version
        .parse::<PositiveDecimal>()
        .map_err(|e| validation(e.to_string()))?;
    if seq.parse_u64()? == 0 {
        return Err(validation("notice sequence must be positive".into()));
    }
    Ok(())
}

macro_rules! pending {
    ($name:ident, $view:ident, $field:ident, $id:ident, $family:ident, $state:expr) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            pub notice_id: String,
            pub server_seq: DecimalString,
            pub $field: $view,
        }

        impl $name {
            pub fn new(
                notice_id: String,
                server_seq: DecimalString,
                $field: $view,
            ) -> Result<Self, MessageError> {
                let notice = Self {
                    notice_id,
                    server_seq,
                    $field,
                };
                notice.validate()?;
                Ok(notice)
            }

            pub fn context(&self) -> NoticeContext<'_> {
                NoticeContext {
                    family: NoticeFamily::$family,
                    notice_id: &self.notice_id,
                    operation_id: &self.$field.$id,
                    state_version: &self.$field.state_version,
                    resolved: false,
                }
            }

            pub(crate) fn validate(&self) -> Result<(), MessageError> {
                validate_context(self.context(), &self.server_seq)?;
                self.$field.validate().map_err(validation)?;
                if self.$field.state != $state {
                    return Err(validation("pending notice requires a pending view".into()));
                }
                Ok(())
            }
        }
    };
}

pending!(
    DeviceApprovalPending,
    EnrollmentView,
    enrollment,
    enrollment_id,
    Approval,
    "pending"
);
pending!(
    DeviceRemovalPending,
    RemovalView,
    removal,
    removal_id,
    Removal,
    "pending"
);
pending!(
    DeviceMergePending,
    MergeView,
    merge,
    merge_id,
    Merge,
    "pending"
);
pending!(
    AccountDeletionPending,
    DeletionView,
    deletion,
    deletion_id,
    AccountDeletion,
    DeletionState::Pending
);

macro_rules! resolved {
    ($name:ident, $ack:ident, $id:ident, $family:ident, $($state:literal)|+) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            pub notice_id: String,
            pub server_seq: DecimalString,
            pub $id: String,
            pub state: String,
            pub state_version: String,
        }

        impl $name {
            pub fn new(notice_id: String, server_seq: DecimalString, $id: String, state: String, state_version: String) -> Result<Self, MessageError> {
                let notice = Self { notice_id, server_seq, $id, state, state_version };
                notice.validate()?;
                Ok(notice)
            }

            pub fn context(&self) -> NoticeContext<'_> {
                NoticeContext {
                    family: NoticeFamily::$family,
                    notice_id: &self.notice_id,
                    operation_id: &self.$id,
                    state_version: &self.state_version,
                    resolved: true,
                }
            }

            pub(crate) fn validate(&self) -> Result<(), MessageError> {
                validate_context(self.context(), &self.server_seq)?;
                if !matches!(self.state.as_str(), $($state)|+) {
                    return Err(validation("invalid resolved notice state".into()));
                }
                Ok(())
            }
        }

        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $ack {
            pub seq: DecimalString,
            pub notice_id: String,
            pub $id: String,
            pub state_version: String,
        }

        impl $ack {
            pub(crate) fn validate(&self) -> Result<(), MessageError> {
                validate_context(NoticeContext {
                    family: NoticeFamily::$family,
                    notice_id: &self.notice_id,
                    operation_id: &self.$id,
                    state_version: &self.state_version,
                    resolved: false,
                }, &self.seq)
            }
        }
    };
}

resolved!(
    DeviceApprovalResolved,
    DeviceApprovalAck,
    enrollment_id,
    Approval,
    "active" | "cancelled"
);
resolved!(
    DeviceRemovalResolved,
    DeviceRemovalAck,
    removal_id,
    Removal,
    "cancelled" | "retiring" | "removed" | "rotated" | "superseded"
);
resolved!(
    DeviceMergeResolved,
    DeviceMergeAck,
    merge_id,
    Merge,
    "cancelled" | "closing" | "merged"
);
resolved!(
    AccountDeletionResolved,
    AccountDeletionAck,
    deletion_id,
    AccountDeletion,
    "cancelled"
);

impl SignedPayload {
    pub fn notice_context(&self) -> Option<NoticeContext<'_>> {
        Some(match self {
            Self::DeviceApprovalPending(n) => n.context(),
            Self::DeviceApprovalResolved(n) => n.context(),
            Self::DeviceRemovalPending(n) => n.context(),
            Self::DeviceRemovalResolved(n) => n.context(),
            Self::DeviceMergePending(n) => n.context(),
            Self::DeviceMergeResolved(n) => n.context(),
            Self::AccountDeletionPending(n) => n.context(),
            Self::AccountDeletionResolved(n) => n.context(),
            _ => return None,
        })
    }
}

impl NoticeContext<'_> {
    /// A fresh transport sequence acknowledges the delivered logical version,
    /// including when its durable seen-mark already exists after a reconnect.
    pub fn ack(self, seq: DecimalString) -> ClientMessage {
        match self.family {
            NoticeFamily::Approval => ClientMessage::DeviceApprovalAck(DeviceApprovalAck {
                seq,
                notice_id: self.notice_id.into(),
                enrollment_id: self.operation_id.into(),
                state_version: self.state_version.into(),
            }),
            NoticeFamily::Removal => ClientMessage::DeviceRemovalAck(DeviceRemovalAck {
                seq,
                notice_id: self.notice_id.into(),
                removal_id: self.operation_id.into(),
                state_version: self.state_version.into(),
            }),
            NoticeFamily::Merge => ClientMessage::DeviceMergeAck(DeviceMergeAck {
                seq,
                notice_id: self.notice_id.into(),
                merge_id: self.operation_id.into(),
                state_version: self.state_version.into(),
            }),
            NoticeFamily::AccountDeletion => {
                ClientMessage::AccountDeletionAck(AccountDeletionAck {
                    seq,
                    notice_id: self.notice_id.into(),
                    deletion_id: self.operation_id.into(),
                    state_version: self.state_version.into(),
                })
            }
        }
    }
}

#[cfg(test)]
#[path = "approval_notices_tests.rs"]
mod tests;
