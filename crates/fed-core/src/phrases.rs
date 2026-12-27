//! The texts of Connected Devices that report no fault, such as those of an approval card, as
//! codes with values that an app can translate. The full English text always goes along.

use cortexkit_causes::{StaticPhraseDefinition as Phrase, StaticValueSpec as Spec, ValueType};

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
    Phrase::new("accept_new_account_key", "system_reason",
        "Asked when the CortexKit account presents another signing key. Yes trusts that key on this computer; the warning tells the person when it is safe to do so."),
    Phrase::new("allow_alfonso_to_answer_approvals", "system_reason",
        "Asked before Alfonso can answer another computer's approval requests. Yes lets Alfonso on this computer answer them; target is the name of the computer that sends the requests.")
        .with_values(&[Spec::new("target", ValueType::Name)]),
    Phrase::new("allow_device_actions", "system_reason",
        "Asked when turning actions back on for a paired device. Yes lets device use the actions here. Availability distinguishes actions available now, future actions with titles, and future actions without titles. Actions is the ready comma-separated list of titles; has_more says whether more counts omitted titles.")
        .with_values(&[
            Spec::new("device", ValueType::Name),
            Spec::choice("availability", &["available", "future_listed", "future_unlisted"]),
            Spec::new("actions", ValueType::Name).optional(),
            Spec::choice("has_more", &["no", "yes"]).optional(),
            Spec::new("more", ValueType::Count).optional(),
        ]),
    Phrase::new("allow_device_sign_ins_and_keys", "system_reason",
        "Asked before a paired device can use the computer's sign-ins and keys. Yes allows that use. Identity says whether device is supplied as a name or only key is shown; key is the displayed short key fingerprint.")
        .with_values(&[
            Spec::choice("identity", &["named", "key_only"]),
            Spec::new("device", ValueType::Name).optional(),
            Spec::new("key", ValueType::Name),
        ]),
    Phrase::new("allow_named_computer_to_add_devices", "system_reason",
        "Asked before a paired computer can add devices here. Yes lets the named target computer with the short fingerprint key add the kinds listed. New phones and desktops can confirm things here; new computers share as if paired by hand.")
        .with_values(&[
            Spec::new("target", ValueType::Name),
            Spec::new("key", ValueType::Name),
            Spec::choice("kinds", &["all", "phones_and_desktops", "phones_and_computers", "desktops_and_computers", "phones", "desktops", "computers"]),
        ]),
    Phrase::new("allow_sharing_switch", "system_reason",
        "Asked before turning on a sharing switch for a paired computer. Yes lets the target computer, identified by its name and key fingerprint, use the actions under switch (its title). Count is the number of operations being shared.")
        .with_values(&[
            Spec::new("target", ValueType::Name),
            Spec::new("key", ValueType::Name),
            Spec::new("switch", ValueType::Name),
            Spec::new("count", ValueType::Count),
        ]),
    Phrase::new("allow_unnamed_computer_to_add_devices", "system_reason",
        "Asked before a paired computer without a name can add devices here. Yes lets the computer with the short fingerprint key add the selected devices (phones, desktops, both, or neither). Computers says whether it can also add other computers.")
        .with_values(&[
            Spec::new("key", ValueType::Name),
            Spec::choice("devices", &["phones", "desktops", "phones_and_desktops", "none"]),
            Spec::choice("computers", &["no", "yes"]),
        ]),
    Phrase::new("choose_computer_hub", "system_reason",
        "Asked when changing the hub for a person's computers. Yes makes the named target computer the hub or stops using a hub, depending on choice.")
        .with_values(&[
            Spec::choice("choice", &["set", "clear"]),
            Spec::new("target", ValueType::Name).optional(),
        ]),
    Phrase::new("confirm_pairing_with_other_computer", "system_reason",
        "Asked while pairing a device to another computer. Yes pairs it if the displayed digits match. Device and target are names; platform is the device's operating system, key its short fingerprint. Class says whether the device is a phone or desktop app and how it can gain access to sign-ins and keys.")
        .with_values(&[
            Spec::new("device", ValueType::Name),
            Spec::new("target", ValueType::Name),
            Spec::choice("platform", &["ios", "android", "macos", "windows", "linux", "unknown"]),
            Spec::new("key", ValueType::Name),
            Spec::new("digits", ValueType::Name),
            Spec::choice("class", &["phone", "app"]),
        ]),
    Phrase::new("give_device_more_operations", "system_reason",
        "Asked when assigning a group that gives a paired device wider access. Yes gives the named device count additional operations.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::new("count", ValueType::Count)]),
    Phrase::new("give_future_devices_more_operations", "system_reason",
        "Asked when widening the default permissions of devices added by another computer. Yes gives those devices count additional operations through the named group. Class says phones or desktop apps.")
        .with_values(&[Spec::choice("class", &["phone", "app"]), Spec::new("count", ValueType::Count), Spec::new("group", ValueType::Name)]),
    Phrase::new("give_group_operation", "system_reason",
        "Asked before adding one operation to the named group. Yes allows the operation or adds it to the share sheet, according to grant. Used_by distinguishes current devices, future devices, or both. Devices is the ready comma-separated list; has_more says whether more counts omitted devices.")
        .with_values(&[
            Spec::new("group", ValueType::Name),
            Spec::choice("grant", &["operation", "share_sheet"]),
            Spec::choice("used_by", &["current", "current_and_future", "future"]),
            Spec::new("devices", ValueType::Name).optional(),
            Spec::choice("has_more", &["no", "yes"]).optional(),
            Spec::new("more", ValueType::Count).optional(),
        ]),
    Phrase::new("introduce_two_computers", "system_reason",
        "Asked when the person wants two already paired computers to pair with each other. Yes has this computer vouch for them both; left and right are their names." )
        .with_values(&[Spec::new("left", ValueType::Name), Spec::new("right", ValueType::Name)]),
    Phrase::new("join_computer_to_account", "system_reason",
        "Asked when approving a computer's request to join and connect to other devices. Yes gives it both kinds of access. Device is its name and platform is its displayed operating system.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::new("platform", ValueType::Name)]),
    Phrase::new("join_device_to_account", "system_reason",
        "Asked when approving a device's request to join the account. Yes lets it join. Device is its name and platform is its displayed operating system.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::new("platform", ValueType::Name)]),
    Phrase::new("keep_account_device", "system_reason",
        "Asked when rejecting a request to remove a device or replace its sign-in. Yes keeps the device or its current sign-in, according to request. Device and platform are its displayed name and operating system.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::new("platform", ValueType::Name), Spec::choice("request", &["membership", "sign_in"])]),
    Phrase::new("keep_replaced_computer", "system_reason",
        "Asked on a computer that another computer took over. Yes keeps this one as a new computer, without bringing its Fonsos or sign-ins back. Identity says whether target, the name of the other computer, is available.")
        .with_values(&[Spec::choice("identity", &["named", "unnamed"]), Spec::new("target", ValueType::Name).optional()]),
    Phrase::new("pair_computer", "system_reason",
        "Asked before two computers pair. Yes pairs with the named target computer and short fingerprint key, only if the digits shown match. Access says what else the pairing allows; answers says whether Alfonso can answer confirmations there. Introduces says whether others, the number of the person's other computers paired along with this one, is shown.")
        .with_values(&[
            Spec::new("target", ValueType::Name), Spec::new("key", ValueType::Name), Spec::new("digits", ValueType::Name),
            Spec::choice("access", &["pair_only", "add_devices", "add_devices_and_computers", "add_computers", "alfonso", "alfonso_and_add_computers"]),
            Spec::choice("answers", &["no", "yes"]).optional(),
            Spec::choice("introduces", &["none", "some"]), Spec::new("others", ValueType::Count).optional(),
        ]),
    Phrase::new("pair_device_with_computers", "system_reason",
        "Asked before pairing a phone or desktop app to multiple computers. Yes gives the named device standard access. Class says phone or desktop app, key is its short fingerprint, and targets says whether computers are listed. Computers is the ready comma-separated list with quotes and short keys to distinguish duplicate names.")
        .with_values(&[
            Spec::choice("class", &["phone", "app"]), Spec::new("device", ValueType::Name), Spec::new("key", ValueType::Name),
            Spec::choice("targets", &["none", "listed"]), Spec::new("computers", ValueType::Name).optional(),
        ]),
    Phrase::new("pair_introduced_computer", "system_reason",
        "Asked on receiving a request from a computer that vouches for another one. Yes pairs with target, the new computer's name, whose short fingerprint is key. Introducer is the name of the computer vouching for it. Here says whether local_computer, this computer's name, is supplied.")
        .with_values(&[
            Spec::choice("here", &["named", "this_computer"]), Spec::new("local_computer", ValueType::Name).optional(),
            Spec::new("target", ValueType::Name), Spec::new("key", ValueType::Name), Spec::new("introducer", ValueType::Name),
        ]),
    Phrase::new("pair_qr_device", "system_reason",
        "Asked before pairing a device by QR code. Yes pairs device, its name, with the displayed short fingerprint key. Class says what kind of device it is; access says where its permissions come from, and group names that group when used. Proof describes the app's release verification; approves says whether the device can also use sign-ins and keys and confirm things here.")
        .with_values(&[
            Spec::new("device", ValueType::Name), Spec::new("key", ValueType::Name), Spec::choice("class", &["phone", "app", "sim"]),
            Spec::choice("access", &["group", "none", "declared"]), Spec::new("group", ValueType::Name).optional(),
            Spec::choice("proof", &["none", "verified", "waiting", "unlocked", "no_hardware", "other_app", "withdrawn", "not_proven"]),
            Spec::choice("approves", &["no", "yes"]),
        ]),
    Phrase::new("record_phone_release_build", "system_reason",
        "Asked when checking the release build on an already paired phone. Yes records that proof and lets the phone use sign-ins and keys and confirm things here once verified. Phone is its name, key is its short fingerprint, and verification says whether Google's list is still needed.")
        .with_values(&[Spec::new("phone", ValueType::Name), Spec::new("key", ValueType::Name), Spec::choice("verification", &["waiting", "verified"])]),
    Phrase::new("remove_account_device", "system_reason",
        "Asked when approving an account device removal. Yes removes it. Device is its name and platform is its displayed operating system.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::new("platform", ValueType::Name)]),
    Phrase::new("restore_device_access", "system_reason",
        "Asked before resetting a paired device's access on this computer. Yes gives the named device back everything switched off here. Shows_count says whether count, the number of actions restored now, is shown.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::choice("shows_count", &["no", "yes"]), Spec::new("count", ValueType::Count).optional()]),
    Phrase::new("review_pair_device_with_computers", "system_reason",
        "The question above the full list of computers when pairing to more than a short prompt can show. Yes gives the named device standard access to count computers. Key is its short fingerprint; class says phone or desktop app and how it can gain access to sign-ins and keys.")
        .with_values(&[Spec::choice("class", &["phone", "app"]), Spec::new("device", ValueType::Name), Spec::new("key", ValueType::Name), Spec::new("count", ValueType::Count)]),
    Phrase::new("set_device_class", "system_reason",
        "Asked when declaring the kind of a paired device for the first time. Yes sets class, the kind, for the named device.")
        .with_values(&[Spec::new("device", ValueType::Name), Spec::choice("class", &["phone", "sim", "app", "computer"])]),
    Phrase::new("set_local_approval_key", "system_reason",
        "Asked before Alfonso gains a key for answering approval requests from this computer. Yes authorizes that key. Change says whether this is the first key or a replacement for the existing key.")
        .with_values(&[Spec::choice("change", &["register", "replace"])]),
    Phrase::new("use_shared_permissions_before_sync", "system_reason",
        "Asked before a returned computer uses shared permissions without hearing from the other computers. Yes starts using them here again; the warning says that permissions taken away meanwhile can count here temporarily."),
];
