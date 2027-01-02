//! The texts of Connected Devices that report no fault, such as those of an approval card, as
//! codes with values that an app can translate. The full English text always goes along.

use cortexkit_causes::{StaticPhraseDefinition as Phrase, StaticValueSpec as Spec, ValueType};

/// Joins the shown names in English: "a, b and c", or "a, b and 3 more" if `total` is larger.
/// The apps join them in the same way, and compare their English sentence with ours.
pub fn english_names(shown: &[String], total: usize) -> String {
    match (shown, total.saturating_sub(shown.len())) {
        ([first @ .., last], 0) if !first.is_empty() => format!("{} and {last}", first.join(", ")),
        (_, 0) => shown.concat(),
        (_, more) => format!("{} and {more} more", shown.join(", ")),
    }
}

/// Not `computer`: the translations have a value of that name already, the one that answers.
const TARGET: &[Spec] = &[Spec::thing("target", "computer")];

/// Listed beside the causes in `causes-callosum.json`.
pub static PHRASES: &[Phrase] = &[
    Phrase::new("ask_until_then", "sentence",
        "What the answer to wait for the other computers means: until one of them is on, Fonsos on this computer ask each time. A line below the button, without a full stop.")
        .with_values(TARGET),
    Phrase::new("back_in_account", "value",
        "Which computer it is, and the day since which it's in the person's account again.")
        .with_values(&[
            Spec::new("since", ValueType::Time),
            Spec::thing("target", "computer"),
        ]),
    Phrase::new("could_not_reach", "label",
        "Stands before the names of the person's other computers that couldn't be reached."),
    Phrase::new("go_on_asking", "sentence",
        "What happens without an answer: until another of the person's computers is on, Fonsos on this computer go on asking each time.")
        .with_values(TARGET),
    Phrase::new("removed_allowed_again", "value",
        "The risk: what the person took away on another computer, while this one was out of the account, would be allowed on this one again until that computer is on.")
        .with_values(TARGET),
    Phrase::new("stop_asking", "sentence",
        "What the yes means: Fonsos on this computer no longer ask about what the person allowed for all computers. A line below the button, without a full stop.")
        .with_values(TARGET),
    Phrase::new("this_computer", "label",
        "Stands before the name of the computer that asks."),
    Phrase::new("unreached_computers", "value",
        "The names of the computers that couldn't be reached.")
        .with_values(&[Spec::new("computers", ValueType::Names)]),
    Phrase::new("use_permissions_again", "title",
        "The question of the card: may this computer use the permissions for all the person's computers again, before it has heard from the others?"),
    Phrase::new("use_permissions_here", "sentence",
        "The question with the computer's name: may Fonsos on it use what the person allowed for all computers?")
        .with_values(TARGET),
    Phrase::new("use_them_now", "button",
        "The yes. \"Them\" are the permissions for all the person's computers."),
    Phrase::new("wait_for_others", "button",
        "The no: wait until one of the person's other computers is on."),
    Phrase::new("what_can_happen", "label",
        "Stands before the risk of the yes."),
    Phrase::new("show_add_computer_code", "sentence",
        "Asked before showing a code on a computer that is not known to be fresh. Yes shows a code someone can use to add this computer to an account."),
    Phrase::new("leave_account_keeps_keys", "sentence",
        "Asked before taking this computer out of its account. Target is this computer's name. Warn when it is the main computer for others or the last device that can approve a new one.")
        .with_values(&[
            Spec::new("target", ValueType::Name),
            Spec::choice("main", &["yes", "no"]),
            Spec::choice("last_approver", &["yes", "no"]),
        ]),
    Phrase::new("accept_new_account_key", "sentence",
        "Asked when the CortexKit account presents another signing key. Yes trusts that key on this computer; the warning tells the person when it is safe to do so."),
    Phrase::new("allow_alfonso_to_answer_approvals", "sentence",
        "Asked before Alfonso can answer another computer's approval requests. Yes lets Alfonso on this computer answer them; target is the name of the computer that sends the requests.")
        .with_values(&[Spec::new("target", ValueType::Name)]),
    Phrase::new("allow_device_actions", "sentence",
        "Asked when turning actions back on for a paired device. Yes lets device use the actions here. Availability distinguishes actions available now, future actions with titles, and future actions without titles. Actions is the ready comma-separated list of titles; has_more says whether more counts omitted titles.")
        .with_values(&[
            Spec::new("device", ValueType::Name),
            Spec::choice("availability", &["available", "future_listed", "future_unlisted"]),
            Spec::new("actions", ValueType::Name).optional(),
            Spec::choice("has_more", &["no", "yes"]).optional(),
            Spec::new("more", ValueType::Count).optional(),
        ]),
    Phrase::new("allow_device_sign_ins_and_keys", "sentence",
        "Asked before a paired device can use the computer's sign-ins and keys. Yes allows that use. Identity says whether the device is named beside its short key fingerprint or identified by the key alone.")
        .with_values(&[
            Spec::choice("identity", &["named", "key_only"]),
            Spec::new("device", ValueType::Name).optional(),
            Spec::new("key", ValueType::Name),
        ]),
    Phrase::new("allow_named_computer_to_add_devices", "sentence",
        "Asked before a paired computer can add devices here. Yes lets the named target computer with the short fingerprint key add the kinds listed. New phones and desktop apps can confirm things here; new computers share as if paired by hand.")
        .with_values(&[
            Spec::new("target", ValueType::Name),
            Spec::new("key", ValueType::Name),
            Spec::choice("kinds", &["all", "phones_and_desktops", "phones_and_computers", "desktops_and_computers", "phones", "desktops", "computers"]),
        ]),
    Phrase::new("allow_sharing_switch", "sentence",
        "Asked before turning on a sharing switch for a paired computer. Yes lets the target computer, identified by its name and displayed short key fingerprint, use the actions under switch (its title). Count is the number of operations being shared.")
        .with_values(&[
            Spec::new("target", ValueType::Name),
            Spec::new("key", ValueType::Name),
            Spec::new("switch", ValueType::Name),
            Spec::new("count", ValueType::Count),
        ]),
    Phrase::new("allow_unnamed_computer_to_add_devices", "sentence",
        "Asked before a paired computer without a name can add devices here. Yes lets the computer with the short fingerprint key add the selected devices (phones, desktop apps, both, or neither). Computers says whether it can also add other computers. One yes allows both kinds of additions when both are asked about.")
        .with_values(&[
            Spec::new("key", ValueType::Name),
            Spec::choice("devices", &["phones", "desktops", "phones_and_desktops", "none"]),
            Spec::choice("computers", &["no", "yes"]),
        ]),
    Phrase::new("cancel_join_and_go_on_alone", "sentence",
        "Asked before cancelling an unfinished join on a computer that never had its own main computer. This computer goes on alone and the other computers do not change. Permissions shared across computers stop here until the person confirms them again. The unnamed variant does not supply a target name.")
        .with_values(&[
            Spec::choice("choice", &["named", "unnamed"]),
            Spec::new("target", ValueType::Name).optional(),
        ]),
    Phrase::new("choose_computer_hub", "sentence",
        "Asked when changing the main computer. Set and clear concern all the person's computers. Rejoin keeps only this computer in sync with the other computer; leave takes only this computer back to what it had before. The unnamed variants do not supply a target name.")
        .with_values(&[
            Spec::choice("choice", &["set", "clear", "rejoin", "rejoin_unnamed", "leave", "leave_unnamed"]),
            Spec::new("target", ValueType::Name).optional(),
        ]),
    Phrase::new("confirm_pairing_with_other_computer", "sentence",
        "Asked while pairing a device to another computer. Yes pairs the named device with the named target computer if the device shows the digits. Platform selects the display name of the device's operating system; key is its short fingerprint. Class says whether standard access is for a phone or desktop app, and whether sign-ins and keys need a confirmation on the target or may already be allowed there.")
        .with_values(&[
            Spec::new("device", ValueType::Name),
            Spec::new("target", ValueType::Name),
            Spec::choice("platform", &["ios", "android", "macos", "windows", "linux", "unknown"]),
            Spec::new("key", ValueType::Name),
            Spec::new("digits", ValueType::Name),
            Spec::choice("class", &["phone", "app"]),
        ]),
    Phrase::new("give_device_more_operations", "sentence",
        "Asked when assigning a group that gives a paired device wider access. Yes gives the named device count additional operations.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::new("count", ValueType::Count)]),
    Phrase::new("give_future_devices_more_operations", "sentence",
        "Asked when widening the default permissions of devices added by another computer. Yes gives count additional operations with the named group to phones or desktop apps (class) that another computer adds.")
        .with_values(&[Spec::choice("class", &["phone", "app"]), Spec::new("count", ValueType::Count), Spec::new("group", ValueType::Name)]),
    Phrase::new("give_group_operation", "sentence",
        "Asked before adding one operation to the named group. Yes allows the operation or adds it to the share sheet, according to grant. Operation is the displayed module name followed by the tool or management operation. Used_by distinguishes current devices, future devices, or both. Devices is the ready comma-separated list; has_more says whether more counts omitted devices.")
        .with_values(&[
            Spec::new("group", ValueType::Name),
            Spec::choice("grant", &["operation", "share_sheet"]),
            Spec::new("operation", ValueType::Name),
            Spec::choice("used_by", &["current", "current_and_future", "future"]),
            Spec::new("devices", ValueType::Name).optional(),
            Spec::choice("has_more", &["no", "yes"]).optional(),
            Spec::new("more", ValueType::Count).optional(),
        ]),
    Phrase::new("introduce_two_computers", "sentence",
        "Asked when the person wants two already paired computers to pair with each other. Yes has this computer vouch for them both; left and right are their names." )
        .with_values(&[Spec::new("left", ValueType::Name), Spec::new("right", ValueType::Name)]),
    Phrase::new("add_computer_that_may_add", "sentence",
        "Asked before adding and pairing a computer by code. The new computer may also introduce computers added later. Name is the new computer. Scope says if it works with just this computer or more; others counts the additional computers when scope is more. Another network adds a ten-minute wait. Replaces names a pairing that this one ends, when replacement is yes.")
        .with_values(&[
            Spec::new("name", ValueType::Name), Spec::new("others", ValueType::Count).optional(),
            Spec::choice("scope", &["this_only", "more"]),
            Spec::choice("network", &["same", "other"]), Spec::choice("replacement", &["no", "yes"]),
            Spec::new("replaces", ValueType::Name).optional(),
        ]),
    Phrase::new("add_computer_to_account", "sentence",
        "Asked before adding and pairing a computer by code. Name is the new computer. Scope says if it works with just this computer or more; others counts the additional computers when scope is more. Another network adds a ten-minute wait. Replaces names a pairing that this one ends, when replacement is yes.")
        .with_values(&[
            Spec::new("name", ValueType::Name), Spec::new("others", ValueType::Count).optional(),
            Spec::choice("scope", &["this_only", "more"]),
            Spec::choice("network", &["same", "other"]), Spec::choice("replacement", &["no", "yes"]),
            Spec::new("replaces", ValueType::Name).optional(),
        ]),
    Phrase::new("join_computer_to_account", "sentence",
        "Asked when approving a computer's request to join and connect to other devices. Yes gives it both kinds of access. Device is its name and platform is the operating system text as displayed, with known systems shown by their usual names.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::new("platform", ValueType::Name)]),
    Phrase::new("join_device_to_account", "sentence",
        "Asked when approving a device's request to join the account. Yes lets it join. Device is its name and platform is the operating system text as displayed, with known systems shown by their usual names.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::new("platform", ValueType::Name)]),
    Phrase::new("keep_account_device", "sentence",
        "Asked when rejecting a request to remove a device or replace its sign-in. Yes keeps the device or its current sign-in, according to request. Device is its name and platform is the operating system text as displayed, with known systems shown by their usual names.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::new("platform", ValueType::Name), Spec::choice("request", &["membership", "sign_in"])]),
    Phrase::new("keep_replaced_computer", "sentence",
        "Asked on a computer that another computer took over. Yes keeps this one as a new computer, without bringing its Fonsos or sign-ins back. Identity says whether target, the name of the other computer, is available.")
        .with_values(&[Spec::choice("identity", &["named", "unnamed"]), Spec::new("target", ValueType::Name).optional()]),
    Phrase::new("keep_work_in_new_account", "sentence",
        "Asked when a computer moves to a different account. Yes keeps its work and permissions for the new account."),
    Phrase::new("start_as_new_computer", "sentence",
        "Asked when starting over and the vault no longer holds the computer's identity. Yes gives the computer a new identity and ends its pairings."),
    Phrase::new("pair_computer", "sentence",
        "Asked before two computers pair. Yes pairs with the named target computer and short fingerprint key, only if the digits shown match. Access says what else the pairing allows, including whether the target may add computers with the same sharing; answers says whether Alfonso can answer confirmations on the target. Introduces says whether the question includes the target pairing with the person's other computers; others is their count.")
        .with_values(&[
            Spec::new("target", ValueType::Name), Spec::new("key", ValueType::Name), Spec::new("digits", ValueType::Name),
            Spec::choice("access", &["pair_only", "add_devices", "add_devices_and_computers", "add_computers", "alfonso", "alfonso_and_add_computers"]),
            Spec::choice("answers", &["no", "yes"]).optional(),
            Spec::choice("introduces", &["none", "some"]), Spec::new("others", ValueType::Count).optional(),
        ]),
    Phrase::new("pair_computer_replacing", "sentence",
        "Asked before pairing with target and ending the pairing with old. Key is the target's short fingerprint and digits must match. Access says what else the pairing allows; answers says whether Alfonso can answer confirmations on the target. Introduces says whether the question includes pairing with the person's other computers; others is their count.")
        .with_values(&[
            Spec::new("target", ValueType::Name), Spec::new("old", ValueType::Name), Spec::new("key", ValueType::Name), Spec::new("digits", ValueType::Name),
            Spec::choice("access", &["pair_only", "add_devices", "add_computers", "alfonso"]),
            Spec::choice("answers", &["no", "yes"]).optional(),
            Spec::choice("introduces", &["none", "some"]), Spec::new("others", ValueType::Count).optional(),
        ]),
    Phrase::new("pair_computer_replacing_and_add_devices_and_computers", "sentence",
        "Asked before pairing with target and ending the pairing with old. Yes also lets the target add computers that share like it, and phones and Alfonso to use sign-ins and keys and confirm here. Key is the target's short fingerprint and digits must match.")
        .with_values(&[
            Spec::new("target", ValueType::Name), Spec::new("old", ValueType::Name), Spec::new("key", ValueType::Name), Spec::new("digits", ValueType::Name),
        ]),
    Phrase::new("pair_computer_replacing_with_alfonso_and_add_computers", "sentence",
        "Asked before pairing with target and ending the pairing with old. Yes also lets Alfonso use the target and lets the target add computers here sharing like it. Answers says whether Alfonso can answer its confirmations. Key is the target's short fingerprint and digits must match. Introduces says whether the question includes pairing with the person's other computers; others is their count.")
        .with_values(&[
            Spec::new("target", ValueType::Name), Spec::new("old", ValueType::Name), Spec::new("key", ValueType::Name), Spec::new("digits", ValueType::Name),
            Spec::choice("answers", &["no", "yes"]),
            Spec::choice("introduces", &["none", "some"]), Spec::new("others", ValueType::Count).optional(),
        ]),
    Phrase::new("pair_device_with_computers", "sentence",
        "Asked before pairing a phone or desktop app to multiple computers. Yes gives the named device standard access. Class says phone or desktop app, key is its short fingerprint, and targets says whether any computers are available. The question mentions sign-ins and keys only if it lists computers. Computers is the ready comma-separated list with quotes and short keys to distinguish duplicate names.")
        .with_values(&[
            Spec::choice("class", &["phone", "app"]), Spec::new("device", ValueType::Name), Spec::new("key", ValueType::Name),
            Spec::choice("targets", &["none", "listed"]), Spec::new("computers", ValueType::Name).optional(),
        ]),
    Phrase::new("pair_device_with_listed_computers", "sentence",
        "Asked before pairing a phone or desktop app to one or more computers. Yes gives the named device standard access to them. Class says phone or desktop app, and key is its short fingerprint. Computers has every name in straight quotes; if two computers have the same name, each has its short key in brackets after it.")
        .with_values(&[
            Spec::choice("class", &["phone", "app"]), Spec::new("device", ValueType::Name), Spec::new("key", ValueType::Name),
            Spec::new("computers", ValueType::Names),
        ]),
    Phrase::new("pair_approved_computer", "sentence",
        "Asked when a phone allowed a computer that was declined or unpaired here before. Yes pairs with target, the computer's name, whose displayed short fingerprint is key, and also lets it bring its own Alfonso. Introducer is the phone's name. Here says whether local_computer, this computer's name, is supplied.")
        .with_values(&[
            Spec::choice("here", &["named", "this_computer"]), Spec::new("local_computer", ValueType::Name).optional(),
            Spec::new("target", ValueType::Name), Spec::new("key", ValueType::Name), Spec::new("introducer", ValueType::Name),
        ]),
    Phrase::new("pair_introduced_computer_with_alfonso", "sentence",
        "Asked on receiving a request from a computer that vouches for another one. Yes pairs with target and also lets it bring its own Alfonso. Key is the target's displayed short key fingerprint. Introducer vouches for it. Here says whether local_computer, this computer's name, is supplied.")
        .with_values(&[
            Spec::choice("here", &["named", "this_computer"]), Spec::new("local_computer", ValueType::Name).optional(),
            Spec::new("target", ValueType::Name), Spec::new("key", ValueType::Name), Spec::new("introducer", ValueType::Name),
        ]),
    Phrase::new("pair_qr_device", "sentence",
        "Asked before pairing a device by QR code. Yes pairs device, its name, with the displayed short fingerprint key. Class says what kind of device it is; access says whether it gets standard access, access through a named group, or no operations. Group is the name of the group when used. Proof describes the app's release verification; approves says whether the device can also use sign-ins and keys and confirm things here.")
        .with_values(&[
            Spec::new("device", ValueType::Name), Spec::new("key", ValueType::Name), Spec::choice("class", &["phone", "app", "sim"]),
            Spec::choice("access", &["group", "none", "declared"]), Spec::new("group", ValueType::Name).optional(),
            Spec::choice("proof", &["none", "verified", "waiting", "unlocked", "no_hardware", "other_app", "withdrawn", "not_proven"]),
            Spec::choice("approves", &["no", "yes"]),
        ]),
    Phrase::new("record_phone_release_build", "sentence",
        "Asked whether to count an already paired phone as running a release of Alfonso. Yes records that proof and lets the phone use sign-ins and keys and confirm things here once verified. Phone is its name, key is its short fingerprint, and verification says whether Google's list is still needed.")
        .with_values(&[Spec::new("phone", ValueType::Name), Spec::new("key", ValueType::Name), Spec::choice("verification", &["waiting", "verified"])]),
    Phrase::new("remove_account_device", "sentence",
        "Asked when approving an account device removal. Yes removes it. Device is its name and platform is the operating system text as displayed, with known systems shown by their usual names.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::new("platform", ValueType::Name)]),
    Phrase::new("restore_device_access", "sentence",
        "Asked before resetting a paired device's access on this computer. Yes gives the named device back everything switched off here. Shows_count says whether count, the number of actions restored now, is shown.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::choice("shows_count", &["no", "yes"]), Spec::new("count", ValueType::Count).optional()]),
    Phrase::new("review_pair_device_with_computers", "sentence",
        "The question above the full list of computers when pairing to more than a short prompt can show. Yes gives the named device standard access to count computers. Key is its short fingerprint; class says phone or desktop app and how it can gain access to sign-ins and keys.")
        .with_values(&[Spec::choice("class", &["phone", "app"]), Spec::new("device", ValueType::Name), Spec::new("key", ValueType::Name), Spec::new("count", ValueType::Count)]),
    Phrase::new("set_device_class", "sentence",
        "Asked when declaring the kind of a paired device for the first time. Yes sets class, the kind, for the named device.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::choice("class", &["phone", "sim", "app", "computer"])]),
    Phrase::new("set_local_approval_key", "sentence",
        "Asked before Alfonso gains a key for answering approval requests from this computer. Yes authorizes that key. Change says whether this is the first key or a replacement for the existing key.")
        .with_values(&[Spec::choice("change", &["register", "replace"])]),
    Phrase::new("set_local_approval_key_on_computers", "sentence",
        "Asked before Alfonso gains a new approval key on a computer that is paired with other computers. Yes also lets what the person allows with the key count on those computers that let this computer add apps."),
    Phrase::new("start_own_main_computer", "sentence",
        "Asked before making this unpaired computer its own main computer. This computer goes on with what it has, and permissions shared across computers stop here until the person confirms them again."),
    Phrase::new("use_shared_permissions_before_sync", "sentence",
        "Asked before a returned computer uses shared permissions without hearing from the other computers. Yes starts using them here again; the warning says that permissions taken away meanwhile can count here temporarily."),
];
