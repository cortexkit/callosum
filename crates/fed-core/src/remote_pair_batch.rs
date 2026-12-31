//! Closed operation payloads for batch remote pairing (fed-wire §3.10).
//!
//! These codecs do not check route admission, the frozen offer, or any live
//! pairing state. Callers must do those checks before acting on a payload.

use std::{collections::BTreeSet, fmt, num::NonZeroU64};

use serde::{de, ser, Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;

use crate::pairing::decode_lower_hex;

pub const MAX_TARGETS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LowerHex<const N: usize>(pub [u8; N]);

impl<const N: usize> fmt::Debug for LowerHex<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl<const N: usize> Serialize for LowerHex<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de, const N: usize> Deserialize<'de> for LowerHex<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        decode_lower_hex(&text).map(Self).ok_or_else(|| {
            de::Error::custom(format_args!("expected {} lowercase hex characters", 2 * N))
        })
    }
}

pub type BatchId = LowerHex<16>;
pub type RequestId = LowerHex<16>;
pub type ConfirmationToken = LowerHex<16>;
pub type WindowId = LowerHex<16>;
pub type Fingerprint = LowerHex<16>;
pub type ShortFingerprint = LowerHex<4>;
pub type Key = LowerHex<32>;
pub type TranscriptHash = LowerHex<32>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Capability(pub LowerHex<32>);

impl fmt::Debug for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Capability([redacted])")
    }
}

impl PartialEq for Capability {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0 .0.ct_eq(&other.0 .0))
    }
}

impl Eq for Capability {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generation(pub NonZeroU64);

impl Serialize for Generation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Generation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.starts_with(['0', '+']) {
            return Err(de::Error::custom(
                "expected a canonical positive u64 string",
            ));
        }
        text.parse()
            .map(Self)
            .map_err(|_| de::Error::custom("expected a canonical positive u64 string"))
    }
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn unique_keys(keys: impl IntoIterator<Item = Key>) -> Result<(), &'static str> {
    let mut seen = BTreeSet::new();
    for key in keys {
        if seen.len() == MAX_TARGETS {
            return Err("at most 16 targets are allowed");
        }
        if !seen.insert(key) {
            return Err("target keys must be distinct");
        }
    }
    Ok(())
}

macro_rules! wire_object {
    ($name:ident, $remote:literal $(, $validate:ident)? { $($(#[$attr:meta])* $field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name { $(pub $field: $ty,)* }

        const _: () = {
            #[derive(Serialize, Deserialize)]
            #[serde(remote = $remote, deny_unknown_fields)]
            struct Wire { $($(#[$attr])* $field: $ty,)* }

            impl Serialize for $name {
                fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                    $(self.$validate().map_err(ser::Error::custom)?;)?
                    Wire::serialize(self, serializer)
                }
            }

            impl<'de> Deserialize<'de> for $name {
                fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                    // A derived struct also accepts a positional sequence. The
                    // wire requires a map, even for an empty operation object.
                    struct ObjectVisitor;
                    impl<'de> de::Visitor<'de> for ObjectVisitor {
                        type Value = $name;

                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                            f.write_str("a closed object")
                        }

                        fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<$name, A::Error> {
                            let value = Wire::deserialize(de::value::MapAccessDeserializer::new(map))?;
                            $(value.$validate().map_err(de::Error::custom)?;)?
                            Ok(value)
                        }
                    }
                    deserializer.deserialize_map(ObjectVisitor)
                }
            }
        };
    };
}

macro_rules! words {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub enum $name { $(#[serde(rename = $wire)] $variant,)+ }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire,)+ }
            }
        }
    };
}

words!(Class { Phone => "phone", App => "app" });
words!(BatchState {
    Confirming => "confirming", Offered => "offered", Pairing => "pairing", Ended => "ended",
});
words!(BatchOutcome { Completed => "completed", Declined => "declined", Cancelled => "cancelled" });
words!(TargetState {
    Waiting => "waiting", Skipped => "skipped", Opened => "opened", Matched => "matched",
    Granted => "granted", NotGranted => "not_granted", Expired => "expired",
    Mismatch => "mismatch", KeyDisagrees => "key_disagrees", AlreadyPaired => "already_paired",
    ResultUnknown => "result_unknown", Declined => "declined",
});
words!(TargetCode {
    Declined => "fed_pairing_declined", Expired => "fed_pairing_expired",
    Busy => "fed_pairing_busy", TargetUnavailable => "fed_target_unavailable",
    NotPaired => "fed_not_paired", NotAllowed => "fed_not_allowed",
    NotAccountDevice => "fed_not_account_device", ClassNotAllowed => "fed_class_not_allowed",
    Failed => "fed_pairing_failed",
});
words!(ExclusionReason { KeyDisagrees => "key_disagrees", AlreadyPaired => "already_paired", Declined => "declined" });
words!(VerdictResult { Matched => "matched" });

words!(BatchOpenRefusal {
    BadRequest => "fed_bad_request", NotAuthorized => "fed_not_authorized",
    NotAccountDevice => "fed_not_account_device", NotPaired => "fed_not_paired",
    ClassNotAllowed => "fed_class_not_allowed", DeviceUnavailable => "fed_device_unavailable",
    LimitsUnsupported => "fed_limits_unsupported", Busy => "fed_pairing_busy",
    TypedConfirmationRequired => "fed_operator_typed_confirmation_required",
    ConfirmationStale => "fed_operator_confirmation_stale",
    PromptTooLong => "fed_prompt_too_long",
});
words!(NamedBatchRefusal {
    BadRequest => "fed_bad_request", NotAuthorized => "fed_not_authorized",
    NotFound => "fed_pairing_not_found",
});
words!(OfferWatchRefusal { BadRequest => "fed_bad_request", NotAuthorized => "fed_not_authorized" });

wire_object!(Device, "Device" {
    fingerprint: Fingerprint,
    name: String,
    class: Class,
});

wire_object!(OfferedTarget, "OfferedTarget" {
    target_key: Key,
    name: String,
    short_fp: ShortFingerprint,
});

wire_object!(Verdict, "Verdict" {
    result: VerdictResult,
    window_id: WindowId,
    generation: Generation,
    transcript_hash: TranscriptHash,
});

wire_object!(LocalAppOpenParams, "LocalAppOpenParams", validate {
    device_key: Key,
    request_id: RequestId,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    window_id: Option<i64>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    added: Option<bool>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    computer: Option<Fingerprint>,
});

impl LocalAppOpenParams {
    fn validate(&self) -> Result<(), &'static str> {
        match (self.added, self.computer, self.window_id) {
            (None, None, _) | (Some(true), Some(_), None) => Ok(()),
            _ => Err("added requires a computer instead of window_id"),
        }
    }
}

wire_object!(PairedDeviceOpenParams, "PairedDeviceOpenParams" {
    device: Fingerprint,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    confirm: Option<ConfirmationToken>,
});

wire_object!(TypedConfirmationDetail, "TypedConfirmationDetail" {
    summary: String,
    confirm: ConfirmationToken,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BatchOpenParams {
    LocalApp(LocalAppOpenParams),
    PairedDevice(PairedDeviceOpenParams),
}

wire_object!(LocalAppOpenReply, "LocalAppOpenReply", validate {
    batch_id: BatchId,
    device: Device,
    targets: Vec<OfferedTarget>,
    request_id: RequestId,
    capability: Capability,
    confirmer_key: Key,
});

impl LocalAppOpenReply {
    fn validate(&self) -> Result<(), &'static str> {
        if self.device.class != Class::App {
            return Err("a stamped open reply requires the app class");
        }
        unique_keys(self.targets.iter().map(|target| target.target_key))
    }
}

wire_object!(PairedDeviceOpenReply, "PairedDeviceOpenReply", validate {
    batch_id: BatchId,
    device: Device,
    targets: Vec<OfferedTarget>,
});

impl PairedDeviceOpenReply {
    fn validate(&self) -> Result<(), &'static str> {
        unique_keys(self.targets.iter().map(|target| target.target_key))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BatchOpenReply {
    LocalApp(LocalAppOpenReply),
    PairedDevice(PairedDeviceOpenReply),
}

wire_object!(BatchIdParams, "BatchIdParams" { batch_id: BatchId });
pub type BatchWatchParams = BatchIdParams;
pub type BatchCancelParams = BatchIdParams;

wire_object!(EmptyReply, "EmptyReply" {});
pub type BatchCancelReply = EmptyReply;
pub type OfferAcceptReply = EmptyReply;
pub type OfferReportReply = EmptyReply;

wire_object!(OfferWatchParams, "OfferWatchParams" {
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    capability: Option<Capability>,
});

wire_object!(ExcludedTarget, "ExcludedTarget" {
    target_key: Key,
    reason: ExclusionReason,
});

wire_object!(OfferAcceptParams, "OfferAcceptParams", validate {
    batch_id: BatchId,
    targets: Vec<Key>,
    excluded: Vec<ExcludedTarget>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    capability: Option<Capability>,
});

impl OfferAcceptParams {
    fn validate(&self) -> Result<(), &'static str> {
        unique_keys(
            self.targets
                .iter()
                .copied()
                .chain(self.excluded.iter().map(|target| target.target_key)),
        )
    }
}

wire_object!(OfferReportParams, "OfferReportParams" {
    batch_id: BatchId,
    target_key: Key,
    window_id: WindowId,
    generation: Generation,
    transcript_hash: TranscriptHash,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    capability: Option<Capability>,
});

fn validate_code(state: TargetState, code: Option<TargetCode>) -> Result<(), &'static str> {
    match (state, code) {
        (TargetState::Expired, Some(TargetCode::Expired))
        | (TargetState::Skipped | TargetState::NotGranted, Some(_)) => Ok(()),
        (TargetState::Expired, _) => Err("expired requires fed_pairing_expired"),
        (TargetState::Skipped | TargetState::NotGranted, None) => Err("target state requires code"),
        (_, Some(_)) => Err("target state does not carry code"),
        (_, None) => Ok(()),
    }
}

wire_object!(LocalTarget, "LocalTarget", validate {
    fingerprint: Fingerprint,
    name: String,
    target_key: Key,
    state: TargetState,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    code: Option<TargetCode>,
});

impl LocalTarget {
    fn validate(&self) -> Result<(), &'static str> {
        validate_code(self.state, self.code)
    }
}

wire_object!(DeviceTarget, "DeviceTarget", validate {
    fingerprint: Fingerprint,
    name: String,
    target_key: Key,
    state: TargetState,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    code: Option<TargetCode>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    window_id: Option<WindowId>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    generation: Option<Generation>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    verdict: Option<Verdict>,
});

impl DeviceTarget {
    fn validate(&self) -> Result<(), &'static str> {
        use TargetState::*;

        validate_code(self.state, self.code)?;
        let binding = self.window_id.zip(self.generation);
        if self.window_id.is_some() != self.generation.is_some() {
            return Err("window_id and generation must occur together");
        }
        match self.state {
            Waiting | Skipped | KeyDisagrees | AlreadyPaired | Declined if binding.is_some() => {
                return Err("target state cannot carry a window binding");
            }
            Opened | Matched | Granted | NotGranted | Mismatch | ResultUnknown
                if binding.is_none() =>
            {
                return Err("target state requires a window binding");
            }
            _ => {}
        }
        match (self.state, &self.verdict) {
            (Matched | Granted | ResultUnknown, None) => Err("target state requires verdict"),
            (Matched | Granted | ResultUnknown | NotGranted, Some(verdict)) => {
                if binding == Some((verdict.window_id, verdict.generation)) {
                    Ok(())
                } else {
                    Err("verdict must bind to the target window")
                }
            }
            (_, Some(_)) => Err("target state does not carry verdict"),
            (_, None) => Ok(()),
        }
    }
}

fn validate_outcome(state: BatchState, outcome: Option<BatchOutcome>) -> Result<(), &'static str> {
    if (state == BatchState::Ended) == outcome.is_some() {
        Ok(())
    } else {
        Err("outcome is required exactly when state is ended")
    }
}

wire_object!(BatchWatchReply, "BatchWatchReply", validate {
    batch_id: BatchId,
    state: BatchState,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    outcome: Option<BatchOutcome>,
    device: Device,
    targets: Vec<LocalTarget>,
});

impl BatchWatchReply {
    fn validate(&self) -> Result<(), &'static str> {
        validate_outcome(self.state, self.outcome)?;
        unique_keys(self.targets.iter().map(|target| target.target_key))
    }
}

wire_object!(OfferWatchReply, "OfferWatchReply", validate {
    batch_id: BatchId,
    state: BatchState,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    outcome: Option<BatchOutcome>,
    device: Device,
    targets: Vec<DeviceTarget>,
});

impl OfferWatchReply {
    fn validate(&self) -> Result<(), &'static str> {
        if self.state == BatchState::Confirming {
            return Err("the D watch cannot show confirming");
        }
        if self.outcome == Some(BatchOutcome::Declined)
            && self.targets.iter().any(|target| {
                !matches!(
                    target.state,
                    TargetState::Declined | TargetState::KeyDisagrees | TargetState::AlreadyPaired
                )
            })
        {
            return Err("a declined offer can only contain excluded targets");
        }
        validate_outcome(self.state, self.outcome)?;
        unique_keys(self.targets.iter().map(|target| target.target_key))
    }
}

#[cfg(test)]
#[path = "remote_pair_batch_tests.rs"]
mod tests;
