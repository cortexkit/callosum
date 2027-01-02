//! The reasons that Connected Devices and its client library (`cortexkit-fed-client`) give for a
//! refusal, a lost connection or a health state, as codes with values that an app can translate.

pub use cortexkit_causes::{Cause, Causes, Started, Value, MAX_CAUSES};
use cortexkit_causes::{Group, StaticCauseDefinition, StaticCauseList, StaticValueSpec, ValueType};

macro_rules! define_causes {
    ($( $code:ident($($arg:ident: $ty:ty),*) => $group:ident, $about:expr
        $(, [$($spec:expr),* $(,)?], |$entry:ident| $values:expr)?; )*) => {
        pub static CAUSES: StaticCauseList = StaticCauseList::new("callosum", &[
            $(StaticCauseDefinition::new(stringify!($code), Group::$group, $about)
                $(.with_values(&[$($spec),*]))?,)*
        ]);

        $(pub fn $code($($arg: $ty),*) -> Cause {
            let cause = Cause::new(stringify!($code), Group::$group);
            $(let $entry = cause;
              let cause = $values;)?
            cause
        })*
    };
}

pub const WORK_NOT_CONFIRMED_TEXT: &str = "This computer is in another account than before. Its Fonsos can't use saved keys and permissions until you allow it.";
pub const WORK_NOT_CONFIRMED_COMMAND: &str = "ck callosum use-shared-permissions";

pub const COMPUTER_ADD_UNFINISHED_REASONS: &[&str] = &[
    "code_unreadable",
    "wrong_code",
    "too_many_codes",
    "no_answer",
    "update_here",
    "update_there",
    "in_other_account",
    "this_computer",
    "not_enrolled",
    "not_offered",
    "not_connected",
    "busy",
    "changed",
    "over",
    "already_joined",
    "declined",
    "not_stored",
    "interrupted",
    "ended",
    "add_not_found",
    "enroll_limit",
    "key_limit",
    "account_deletion_pending",
    "approval_unavailable",
    "add_limit",
    "rate_limited",
    "challenge_limit",
    "enrolled_elsewhere",
    "enroll_conflict",
    "key_retired",
    "service_refused",
];

fn with_optional(cause: Cause, key: &str, value: Option<Value>) -> Cause {
    match value {
        Some(value) => cause.with_value(key, value),
        None => cause,
    }
}

define_causes! {
    account_deleted() => SIGN_IN,
        "The account of this computer was deleted, so the computer is signed out. Pairings stay.";
    account_key_changed() => SIGN_IN,
        "The account presents another signing key than the one this computer knows. An account's key never changes by itself.";
    account_refused_computer() => SIGN_IN,
        "The account service refused this computer's connection. Direct connections go on working.";
    account_unreachable(since: Option<u64>) => CONNECTION,
        "The account service couldn't be reached. Devices still connect directly in the same network.",
        [
            StaticValueSpec::new("since", ValueType::Time).optional(),
        ], |cause| {
            with_optional(cause, "since", since.map(Value::time))
        };
    add_computer_already_connected() => SIGN_IN,
        "This computer is in your account and already works with other computers.";
    add_computer_in_other_account() => SIGN_IN,
        "This computer is in an account already. Take it out of that account first.";
    add_computer_not_confirmed() => PERMISSION,
        "No code was shown because nobody confirmed on this computer.";
    add_computer_over() => NOT_FOUND,
        "This request to add a computer has ended.";
    add_computer_too_many_codes() => LIMIT,
        "Too many codes were used up without adding this computer. Try again after the wait.";
    add_computer_waiting() => WAIT,
        "An approval to add this computer is still waiting. Finish it before starting another code.";
    address_unusable(address: &str, why: &str) => SETTINGS,
        "Connected Devices can't accept direct connections at the address in its settings. Devices connect through the account meanwhile.",
        [
            StaticValueSpec::new("address", ValueType::Name),
            StaticValueSpec::choice("why", &["in_use", "not_allowed", "not_here", "other"]),
        ], |cause| {
            let cause = cause.with_value("address", Value::name(address));
            cause.with_value("why", Value::choice(why))
        };
    app_proof_missing() => PERMISSION,
        "No valid proof came that the phone runs a released version of Alfonso.";
    backup_list_old() => DISK,
        "The file that tells Backup and Restore what to save of Connected Devices is missing or old, so backups made since then may lack the paired devices. A restart writes it anew.";
    bus_unreachable(duration_ms: u64) => CONNECTION,
        "The message bus on this computer doesn't answer Connected Devices, so other parts don't hear about removed devices.",
        [
            StaticValueSpec::new("for", ValueType::Duration),
        ], |cause| {
            cause.with_value("for", Value::duration(duration_ms))
        };
    changes_full() => LIMIT,
        "A paired device has so many unconfirmed changes here that this computer takes no more from it.";
    check_failed() => DEFECT,
        "Connected Devices couldn't check its own state, so nothing is known about it.";
    check_unfinished() => OTHER,
        "A check of Connected Devices' data couldn't be done this time. Nothing is known to be wrong.";
    computer_add_unfinished(reason: &str) => OTHER,
        "This computer couldn't finish adding a computer by code. Reason says why; \
        code_unreadable: the text isn't a code; wrong_code: it didn't match; \
        too_many_codes: too many attempts didn't work; no_answer: the new computer didn't answer in time; \
        update_here: update this computer; update_there: update the new computer; \
        in_other_account: the new computer reports another account; this_computer: the code belongs to this computer; \
        not_enrolled: this computer isn't in an account; not_offered: the account can't add by code; \
        not_connected: the account service couldn't be reached; busy: another addition is in progress; \
        changed: review the updated details; over: the step is over; already_joined: use ordinary removal instead; \
        declined: the addition was declined; not_stored: the new computer didn't save the approval; \
        interrupted: this computer restarted before the other one saved the approval; ended: the approval ended before joining; \
        add_not_found: there's no open request; enroll_limit: the account has too many devices; \
        key_limit: the account has too many keys; account_deletion_pending: the account is scheduled for deletion; \
        approval_unavailable: the service isn't taking approvals now; add_limit: too many additions; \
        rate_limited: too many requests; challenge_limit: too many challenges; \
        enrolled_elsewhere: the service knows the new computer in another account; \
        enroll_conflict: the service already knows the computer in this account; \
        key_retired: the new computer needs a new account key; service_refused: another failure at the account service.",
        [StaticValueSpec::choice("reason", COMPUTER_ADD_UNFINISHED_REASONS)], |cause| {
            cause.with_value("reason", Value::choice(reason))
        };
    code_expired() => INPUT,
        "The pairing code is too old, or a newer one has replaced it.";
    code_not_from_account() => NOT_FOUND,
        "The computer in the pairing code isn't one of the account's computers, so the app doesn't connect to it.";
    code_too_new() => UPDATE,
        "The pairing code comes from a newer version than this app knows.";
    code_unknown() => INPUT,
        "What was scanned isn't a pairing code.";
    codes_differ() => PERMISSION,
        "The two devices computed different codes. Somebody may have got in between. Nothing was paired.";
    companion_not_accepted() => WAIT,
        "Continue on this computer to finish adding it to the account before signing in to Alfonso.";
    companion_not_added_by_code() => SIGN_IN,
        "This computer wasn't added with a code. Sign in to Alfonso as usual.";
    companion_not_allowed() => SIGN_IN,
        "The account couldn't add this computer's Alfonso without approval. Sign in to Alfonso as usual.";
    computer_away(target: Value, since: Option<u64>) => CONNECTION,
        "The computer can't be reached. Whether it's off, asleep or offline can't be known from here.",
        [
            StaticValueSpec::thing("target", "computer"),
            StaticValueSpec::new("since", ValueType::Time).optional(),
        ], |cause| {
            let cause = cause.with_value("target", target);
            with_optional(cause, "since", since.map(Value::time))
        };
    computer_hung_up(target: Value) => CONNECTION,
        "Something at the computer's address closed the connection without a word. The cause can't be known.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    computer_lists_failed() => UPDATE,
        "Two paired computers couldn't exchange the lists of what they offer each other, so something of the other computer can be missing here.";
    computer_waiting_for_continue(target: Value) => PERMISSION,
        "Somebody has to press ‘Continue’ on the computer before it can connect.",
        [StaticValueSpec::thing("target", "computer")], |cause| {
            cause.with_value("target", target)
        };
    computer_needs_permission(target: Value) => PERMISSION,
        "The target computer doesn't let this computer add devices of that kind.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    computer_needs_update(target: Value) => UPDATE,
        "The computer's CortexKit is too old for this device or for what was asked. Nothing was done.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    computer_removed() => SIGN_IN,
        "This computer was taken out of the account. Add it again with a sign-in, then pair it again.";
    computer_replaced(at: u64) => OTHER,
        "This computer's data was brought to another computer, and its Fonsos work there now.",
        [
            StaticValueSpec::new("at", ValueType::Time),
        ], |cause| {
            cause.with_value("at", Value::time(at))
        };
    computer_restarting(target: Value) => WAIT,
        "The computer said that CortexKit restarts there. It comes back within a minute.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    connection_lost(target: Value) => CONNECTION,
        "The connection ended before the answer came. The work may have happened.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    device_changed() => OTHER,
        "The device or its place in the account changed while it was being paired. Nothing was paired.";
    device_gone() => NOT_FOUND,
        "The device isn't in the account any more, or it was removed during the pairing.";
    device_key_unusable() => DEFECT,
        "The program couldn't use this device's own key.";
    device_link_failed() => CONNECTION,
        "A connection to a paired device ended because one side sent something that the other can't accept. It clears after the next good connection.";
    device_list_missing() => WAIT,
        "This device is in the account but hasn't read the account's list of devices yet.";
    device_not_pairable() => NOT_FOUND,
        "The device that was chosen can't be paired now, for example because it's paired already or left the account.";
    device_needs_update() => UPDATE,
        "This device's program is too old for the computer or for the account service. Nothing was done.";
    device_settings_unread() => DISK,
        "The saved devices and permission groups couldn't be read or applied.";
    devices_cannot_connect() => CONNECTION,
        "No device is connected, and at least one can't be used until something changes. A device that sleeps or is off never causes this.";
    devices_held() => DISK,
        "An older device list was put back, and nobody can tell which of its devices were unpaired since, so none may connect.";
    history_broken() => DEFECT,
        "The record of what devices did here was changed or lost a part. Nothing can be repaired by the person; a report helps.";
    history_not_kept() => DISK,
        "What devices do here isn't being recorded at the moment. The devices work.";
    identity_in_two_places() => SETTINGS,
        "Another computer runs with the same identity, usually after a home folder was copied. Devices reach now one, now the other. Stop CortexKit on one of the two.";
    identity_missing() => NOT_FOUND,
        "The vault doesn't have this computer's identity any more, so no paired device can connect. Put the vault's earlier data back. If you don't have it, run ck callosum start-anew.";
    identity_of_another_computer() => SETTINGS,
        "The vault's data is from another computer, so no paired device can connect. Put this computer's own vault data back. If you don't have it, run ck callosum start-anew.";
    identity_put_aside(name: &str) => SETTINGS,
        "This computer's own identity was put aside in the Credential Vault. Put it back with ck auth module-secret put-back --module callosum --name <name>, then run ck module restart callosum.",
        [
            StaticValueSpec::new("name", ValueType::Name),
        ], |cause| {
            cause.with_value("name", Value::name(name))
        };
    identity_waiting() => WAIT,
        "The vault hasn't answered yet, so this computer's key isn't loaded and no device can connect.";
    internal_fault() => DEFECT,
        "A fault of Connected Devices that the person can't solve.";
    no_answer_in_time(target: Value) => CONNECTION,
        "No answer came in time. The work may have happened.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    no_network() => CONNECTION,
        "This device has no network.";
    no_network_address() => CONNECTION,
        "The computer's network interfaces couldn't be listed, so its addresses may be out of date for other devices.";
    no_way_to_computer() => CONNECTION,
        "Neither a direct connection nor one through the account could be opened.";
    nobody_can_connect() => CONNECTION,
        "A phone couldn't reach this computer: no address accepts connections, and the account isn't connected.";
    not_allowed_there(target: Value) => PERMISSION,
        "The computer doesn't allow this device to do that. With `device`, that's the computer that asked and passes the answer on.",
        [
            StaticValueSpec::thing("target", "computer"),
            StaticValueSpec::thing("device", "computer").optional(),
        ], |cause| {
            cause.with_value("target", target)
        };
    not_from_this_program() => PERMISSION,
        "Only certain programs on this computer may ask for that. Nothing was done.";
    not_in_account() => SIGN_IN,
        "This computer isn't in a CortexKit account yet, so it can't pair with anything.";
    not_paired(target: Value) => NOT_FOUND,
        "This device has no pairing with the computer.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    not_sent(target: Value) => CONNECTION,
        "The connection ended before the change was sent. Nothing was done; the same can be sent again.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    older_data_here() => OTHER,
        "A paired device knows a newer key of this computer than the computer itself, usually after an older backup was put back. That device doesn't get this computer's key until the two are paired again. `device` is there if it's exactly one.",
        [
            StaticValueSpec::thing("device", "computer").optional(),
        ], |cause| {
            cause
        };
    outcome_forgotten(target: Value) => OTHER,
        "The computer no longer knows how an earlier change ended.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    paired_otherwise() => INPUT,
        "The device is already paired in another way, for example as a computer.";
    pairing_busy(duration_ms: Option<u64>) => WAIT,
        "Another pairing is going on. It ends after a few minutes at most.",
        [
            StaticValueSpec::new("for", ValueType::Duration).optional(),
        ], |cause| {
            with_optional(cause, "for", duration_ms.map(Value::duration))
        };
    pairing_changed_meanwhile(target: Value) => OTHER,
        "The two devices were unpaired or paired again while the person was asked. Nothing was changed.",
        [StaticValueSpec::thing("target", "computer")], |cause| {
            cause.with_value("target", target)
        };
    pairing_declined(location: &str) => PERMISSION,
        "Somebody said no, on this device or on the other one. Nothing was paired.",
        [
            StaticValueSpec::choice("where", &["here", "there", "unknown"]),
        ], |cause| {
            cause.with_value("where", Value::choice(location))
        };
    pairing_expired() => WAIT,
        "Nobody answered in time. Nothing was paired.";
    pairing_failed() => DEFECT,
        "The pairing failed for a reason that the person can't change.";
    pairing_failed_there(target: Value) => OTHER,
        "The other device couldn't finish the pairing, or the connection to it was lost.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    pairing_interrupted() => CONNECTION,
        "The pairing broke off on this device. The other one may show it as paired.";
    pairing_not_confirmed() => PERMISSION,
        "The person didn't confirm the words on this device. Nothing was saved here.";
    pairing_over() => OTHER,
        "This pairing has ended: its time was over, it was stopped, or a newer one took its place. Nothing was paired.";
    pairing_refused() => PERMISSION,
        "The computer ended the pairing: somebody declined there, the words were typed wrong, or it couldn't finish. Only the computer knows which.";
    pairing_unanswered() => CONNECTION,
        "The other device took the connection, but no pairing came of it. The cause can't be known.";
    part_not_answering(target: Value, part: Value) => CONNECTION,
        "The part of CortexKit that was asked doesn't answer on that computer.",
        [
            StaticValueSpec::thing("target", "computer"),
            StaticValueSpec::thing("part", "module"),
        ], |cause| {
            let cause = cause.with_value("target", target);
            cause.with_value("part", part)
        };
    part_not_offered(target: Value, part: Value) => NOT_FOUND,
        "The computer doesn't have the part that was asked, or doesn't offer it to this device.",
        [
            StaticValueSpec::thing("target", "computer"),
            StaticValueSpec::thing("part", "module"),
        ], |cause| {
            let cause = cause.with_value("target", target);
            cause.with_value("part", part)
        };
    part_restoring(target: Value, part: Value) => WAIT,
        "The data of that part is being brought back from a backup on that computer, which can take hours. It starts by itself after it. Nothing was done.",
        [StaticValueSpec::thing("part", "module"), StaticValueSpec::thing("target", "computer")], |cause| {
            cause.with_value("target", target).with_value("part", part)
        };
    part_starting(target: Value, part: Value) => WAIT,
        "The part of CortexKit that was asked is starting on that computer. Nothing was done; the same can be asked again.",
        [StaticValueSpec::thing("part", "module"), StaticValueSpec::thing("target", "computer")], |cause| {
            cause.with_value("target", target).with_value("part", part)
        };
    permissions_paused() => PERMISSION,
        "This computer is back in the account and waits to hear from another computer which shared permissions were taken away meanwhile.";
    permissions_unread(since: u64) => CONNECTION,
        "Changes to shared permissions from the person's other computers couldn't be read since the given time, so one that was taken away can still count here.",
        [
            StaticValueSpec::new("since", ValueType::Time),
        ], |cause| {
            cause.with_value("since", Value::time(since))
        };
    permissions_wait_for_main(computer: Value) => WAIT,
        "Parts of CortexKit here can't use the permissions for all the person's computers until the main computer can be reached. They ask for them again by themselves.",
        [StaticValueSpec::thing("computer", "computer")], |cause| {
            cause.with_value("computer", computer)
        };
    phone_not_verified() => PERMISSION,
        "The phone isn't a paired and verified phone here any more.";
    port_moved(taken: &str, used: &str) => SETTINGS,
        "Another program had the usual port, so Connected Devices took the next free one. Nothing to do, except for a firewall rule.",
        [
            StaticValueSpec::new("taken", ValueType::Name),
            StaticValueSpec::new("used", ValueType::Name),
        ], |cause| {
            let cause = cause.with_value("taken", Value::name(taken));
            cause.with_value("used", Value::name(used))
        };
    remote_tools_off() => SETTINGS,
        "The person switched off tools of other computers in the settings of this computer. Nothing was done.";
    removal_too_new() => UPDATE,
        "A shared permission was taken away in a form that this version can't read, so it may still count here until CortexKit is updated.";
    removed_by_computer(target: Value) => PERMISSION,
        "The computer proved that it no longer accepts this device. Pair it again.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    router_port_lost() => CONNECTION,
        "The router ended the port mapping. Devices still connect in the local network and through the account.";
    same_computer_id(target: Value) => SETTINGS,
        "The other computer has the same id as another one of the person's, usually because it's a copy of it.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    saved_request_unreadable() => DISK,
        "The saved request to join an account can't be read, so this computer can't sign in before it's removed.";
    settings_not_approved() => SETTINGS,
        "Connected Devices runs with its built-in settings until the person approves the saved ones.";
    settings_refused() => SETTINGS,
        "The settings of Connected Devices have a mistake, so they aren't used.";
    sharing_switch_gone() => NOT_FOUND,
        "The switch for something shared with a device doesn't exist any more. Nothing was changed.";
    sign_in_ending(at: u64) => SIGN_IN,
        "The sign-in to the account couldn't be renewed and ends soon. Connected Devices goes on trying.",
        [
            StaticValueSpec::new("at", ValueType::Time),
        ], |cause| {
            cause.with_value("at", Value::time(at))
        };
    sign_in_needed() => SIGN_IN,
        "Only a part of this computer's sign-in to the account is left, for example after a restore. Sign in again.";
    some_devices_cannot_connect(count: u64, total: u64) => CONNECTION,
        "Some paired devices can't be used until something changes. A device that sleeps or is off doesn't count.",
        [
            StaticValueSpec::new("count", ValueType::Count),
            StaticValueSpec::new("total", ValueType::Count),
        ], |cause| {
            let cause = cause.with_value("count", Value::count(count));
            cause.with_value("total", Value::count(total))
        };
    still_starting(target: Value) => WAIT,
        "CortexKit is starting on the computer. Nothing was done; the same can be asked again.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    store_damaged() => DISK,
        "The database of Connected Devices is damaged or can't be read. The person can try to repair it with `ck doctor --fix` and keep their paired devices and permissions.";
    store_log_large() => LIMIT,
        "The log of recent changes beside the database has grown over 256 MiB. A restart of Connected Devices shrinks it.";
    target_left_account(target: Value) => NOT_FOUND,
        "The computer was removed from the account. Nothing was done.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    too_large(most: Option<u64>) => LIMIT,
        "What was sent, or the answer to it, is larger than the connection takes.",
        [
            StaticValueSpec::new("most", ValueType::Size).optional(),
        ], |cause| {
            with_optional(cause, "most", most.map(Value::size))
        };
    too_many_unconfirmed(target: Value) => LIMIT,
        "The computer takes no more changes from this device, because too many earlier ones are unconfirmed. Nothing was done. With `device`, that's the computer that asked and passes the answer on.",
        [
            StaticValueSpec::thing("target", "computer"),
            StaticValueSpec::thing("device", "computer").optional(),
        ], |cause| {
            cause.with_value("target", target)
        };
    too_much_at_once(target: Value) => WAIT,
        "Too much goes on between the two devices at once. Nothing was done; the same can be asked again.",
        [
            StaticValueSpec::thing("target", "computer"),
        ], |cause| {
            cause.with_value("target", target)
        };
    unpaired_again(count: u64) => OTHER,
        "An older device list was put back. Devices that had been unpaired since were unpaired again. Nothing to do.",
        [
            StaticValueSpec::new("count", ValueType::Count),
        ], |cause| {
            cause.with_value("count", Value::count(count))
        };
    unpaired_device_fault() => CONNECTION,
        "A device that isn't paired yet can't be used until something changes. The paired ones are fine.";
    unpaired_record_damaged() => DISK,
        "The record of unpaired devices is damaged or can't be read. Everything else works, but paired devices can't be brought back from a trust backup until it's repaired.";
    vault_too_old() => UPDATE,
        "The vault is too old for this version of Connected Devices, so no device can connect. Update the vault.";
    words_wrong() => INPUT,
        "The four words that were typed don't match the ones on the phone. Nothing was paired.";
    work_not_confirmed() => PERMISSION, WORK_NOT_CONFIRMED_TEXT;
    wrong_kind_of_device() => INPUT,
        "The device isn't of the kind that was chosen, for example a computer and not a phone.";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_list_matches_checked_static_list() {
        let list = CAUSES.to_list_with_phrases(crate::phrases::PHRASES);
        list.check().expect("valid Callosum causes and phrases");
        let published = include_str!("../causes-callosum.json");
        assert_eq!(list.to_json(), published);
    }

    #[test]
    fn started_agrees_with_published_local_caller_classes() {
        let file = include_str!("../../../test-vectors/local-caller-outcomes-v2/cases.json");
        let records: serde_json::Value = serde_json::from_str(file).unwrap();
        for case in records["cases"].as_array().unwrap() {
            let error = &case["error"];
            let code = error["code"].as_str().unwrap();
            if !code.starts_with("fed_") {
                continue;
            }
            let cause = for_wire_code(
                code,
                error.get("detail"),
                CallSource::Unspecified,
                Some(target("peer", None)),
                Some("example-module"),
                None,
            );
            if code == "fed_cancelled" {
                assert!(cause.is_none());
                assert_eq!(case["class"], "possibly forwarded");
                continue;
            }
            let cause = cause.unwrap_or_else(|| panic!("missing explanation of {code}"));
            CAUSES.to_list().allows(&cause).unwrap();
            assert_eq!(
                cause.started.as_ref().map(Started::as_str),
                (case["class"] == "never sent").then_some("no"),
                "{code}"
            );
        }
        for (source, expected) in [
            (CallSource::UnaryTerminal, None),
            (CallSource::Watch, None),
            (CallSource::Unspecified, None),
            (CallSource::ChangeTerminal, Some("unknown")),
        ] {
            let cause = for_wire_code(
                "fed_partition",
                None,
                source,
                Some(target("peer", None)),
                None,
                None,
            )
            .unwrap();
            assert_eq!(cause.started.as_ref().map(Started::as_str), expected);
        }
        for code in ["fed_not_exposed", "fed_target_unavailable"] {
            let explanation = |source| {
                for_wire_code(
                    code,
                    None,
                    source,
                    Some(target("peer", None)),
                    Some("module"),
                    None,
                )
                .unwrap()
            };
            assert_eq!(
                explanation(CallSource::Watch)
                    .started
                    .as_ref()
                    .map(Started::as_str),
                None
            );
            assert_eq!(
                explanation(CallSource::UnaryTerminal)
                    .started
                    .unwrap()
                    .as_str(),
                "no"
            );
        }
        let payload = for_wire_code(
            "fed_payload_too_large",
            None,
            CallSource::UnaryTerminal,
            None,
            None,
            Some(4096),
        )
        .unwrap();
        assert_eq!(payload.values["most"], Value::size(4096));
        assert_eq!(payload.started.unwrap().as_str(), "no");
        for (detail, expected) in [
            (
                serde_json::json!({"host_reason": "restoring", "host_refusal": "module_warming"}),
                "part_restoring",
            ),
            (
                serde_json::json!({"host_refusal": "module_warming"}),
                "part_starting",
            ),
            (
                serde_json::json!({"host_refusal": "module_reloading"}),
                "part_starting",
            ),
            (
                serde_json::json!({"host_reason": "other"}),
                "part_not_answering",
            ),
        ] {
            for (source, started) in [
                (CallSource::UnaryTerminal, Some("no")),
                (CallSource::Watch, None),
            ] {
                let cause = for_wire_code(
                    "fed_target_unavailable",
                    Some(&detail),
                    source,
                    Some(target("work", Some("Work computer"))),
                    Some("calendar"),
                    None,
                )
                .unwrap();
                assert_eq!(cause.code, expected);
                assert_eq!(cause.started.as_ref().map(Started::as_str), started);
                assert_eq!(cause.values["part"], Value::thing("calendar"));
            }
        }
        for (reason, expected) in [
            ("revoked", "not_allowed_there"),
            ("not_exposed", "not_allowed_there"),
            ("module_restarted", "part_starting"),
            ("draining", "computer_restarting"),
            ("lagged", "connection_lost"),
            ("a reason of a later version", "connection_lost"),
        ] {
            let ended = for_wire_code(
                "fed_subscription_ended",
                Some(&serde_json::json!({"reason": reason})),
                CallSource::Watch,
                Some(target("work", None)),
                Some("calendar"),
                None,
            )
            .unwrap();
            assert_eq!(ended.code, expected, "{reason}");
            assert!(ended.started.is_none());
        }
        for definition in &CAUSES.to_list().causes {
            let takes_device = definition.code != "older_data_here"
                && definition.values.iter().any(|value| value.name == "device");
            let named = asked_by(
                Cause::new(definition.code.clone(), definition.group.clone()),
                target("studio", None),
            );
            assert_eq!(named.values.contains_key("device"), takes_device);
        }
        let disabled = for_wire_code(
            "fed_remote_tools_off",
            None,
            CallSource::UnaryTerminal,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(disabled.code, "remote_tools_off");
        assert_eq!(disabled.started.unwrap().as_str(), "no");
    }
}

#[derive(Clone, Copy)]
pub enum CallSource {
    /// The error answers a unary call. `docs/fed-wire.md` §8.5 gives some codes
    /// stronger guarantees here than they have on a watch.
    UnaryTerminal,
    /// The caller asked to make a change, or the call could have a cost.
    ChangeTerminal,
    Watch,
    /// The response doesn't establish that it came from a unary call.
    Unspecified,
}

/// Builds the shared explanation, but only when all required values are known.
/// `most` is the declared limit at the refusal site, not parsed from a message.
pub fn for_wire_code(
    code: &str,
    detail: Option<&serde_json::Value>,
    source: CallSource,
    target: Option<Value>,
    part: Option<&str>,
    most: Option<u64>,
) -> Option<Cause> {
    let since = detail
        .and_then(|detail| detail.get("away_since_ms"))
        .and_then(serde_json::Value::as_u64)
        .filter(|&n| n <= cortexkit_causes::MAX_SAFE_INTEGER);
    let hint = |field| {
        detail
            .and_then(|detail| detail.get(field))
            .and_then(serde_json::Value::as_str)
    };
    let cause = match code {
        "fed_peer_away" => computer_away(target?, since),
        "fed_not_exposed" => not_allowed_there(target?),
        "fed_unknown_module" => part_not_offered(target?, Value::thing(part?)),
        "fed_not_ready" => still_starting(target?),
        "fed_busy" | "fed_subscription_limit" | "fed_deferred_quota_full" => {
            too_much_at_once(target?)
        }
        "fed_payload_too_large" => {
            too_large(most.filter(|&n| n <= cortexkit_causes::MAX_SAFE_INTEGER))
        }
        "fed_body_too_large" => too_large(None),
        "fed_ledger_full" => too_many_unconfirmed(target?),
        "fed_effects_unsupported"
        | "fed_subscription_unsupported"
        | "fed_limits_unsupported"
        | "fed_payload_not_accepted"
        | "fed_link_not_quantum_safe"
        | "fed_claim_unsupported" => computer_needs_update(target?),
        "fed_target_unavailable" => {
            let (target, part) = (target?, Value::thing(part?));
            if hint("host_reason") == Some("restoring") {
                part_restoring(target, part)
            } else if matches!(
                hint("host_refusal"),
                Some("module_warming" | "module_reloading")
            ) {
                part_starting(target, part)
            } else {
                part_not_answering(target, part)
            }
        }
        // `docs/fed-wire.md` §8.9 lists how a watch can end.
        "fed_subscription_ended" => match hint("reason") {
            Some("not_exposed" | "revoked") => not_allowed_there(target?),
            Some("module_restarted") => part_starting(target?, Value::thing(part?)),
            Some("draining") => computer_restarting(target?),
            _ => connection_lost(target?),
        },
        "fed_deadline" => no_answer_in_time(target?),
        "fed_partition"
        | "fed_session_closed"
        | "fed_shutdown"
        | "fed_dispatch_ambiguous"
        | "fed_admission_fenced" => connection_lost(target?),
        "fed_not_sent" => not_sent(target?),
        "fed_outcome_expired" | "fed_seq_fenced" => outcome_forgotten(target?),
        "fed_tombstoned" | "fed_suspended" => target_left_account(target?),
        "fed_not_authorized" => not_from_this_program(),
        "fed_remote_tools_off" => remote_tools_off(),
        "fed_bad_call"
        | "fed_bad_route"
        | "fed_duplicate_effect"
        | "fed_mutability_stale"
        | "fed_claim_mismatch"
        | "fed_not_deferrable"
        | "fed_internal" => internal_fault(),
        _ => return None,
    };
    let unary = matches!(
        source,
        CallSource::UnaryTerminal | CallSource::ChangeTerminal
    );
    let changed = matches!(source, CallSource::ChangeTerminal);
    let started = match code {
        "fed_not_exposed" if matches!(source, CallSource::Watch) => {
            return cause.check().ok().map(|()| cause)
        }
        "fed_not_exposed" | "fed_target_unavailable" if !unary => None,
        code if crate::frame::ledgered_refusal_proves_never_ran(code) => Some(Started::NO),
        // These codes prove the request was refused before dispatch or the
        // origin later verified it did not dispatch. They aren't proofs drawn
        // from a peer's direct reply to a mutation.
        "fed_peer_away"
        | "fed_subscription_limit"
        | "fed_deferred_quota_full"
        | "fed_effects_unsupported"
        | "fed_subscription_unsupported"
        | "fed_limits_unsupported"
        | "fed_link_not_quantum_safe"
        | "fed_not_sent"
        | "fed_tombstoned"
        | "fed_not_authorized"
        | "fed_remote_tools_off"
        | "fed_bad_route"
        | "fed_mutability_stale"
        | "fed_not_deferrable" => Some(Started::NO),
        _ => changed.then_some(Started::UNKNOWN),
    };
    let cause = match started {
        Some(started) => cause.with_started(started),
        None => cause,
    };
    cause.check().ok()?;
    Some(cause)
}

/// Adds to a refusal which computer was refused. The sentences say "this device", which is right
/// when the device that shows the sentence made the call. But a phone can also show a refusal
/// that one computer got from another; then the sentence needs that computer's name.
pub fn asked_by(cause: Cause, device: Value) -> Cause {
    match cause.code.as_str() {
        "not_allowed_there" | "too_many_unconfirmed" => cause.with_value("device", device),
        _ => cause,
    }
}

/// Use the fingerprint while pairing: the machine ID is still the other
/// computer's claim, and it may already belong to a different computer. For
/// a paired computer, pass its bound machine ID when available; otherwise
/// pass the fingerprint. The saved name is optional and cannot be the ID.
pub fn target(id: &str, name: Option<&str>) -> Value {
    match name {
        Some(name)
            if name != id
                && !name.is_empty()
                && name.chars().count() <= cortexkit_causes::MAX_VALUE_TEXT_CHARS
                && !name.chars().any(char::is_control) =>
        {
            Value::thing_named(id, name)
        }
        _ => Value::thing(id),
    }
}
