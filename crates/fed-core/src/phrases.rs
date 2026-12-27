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
];
