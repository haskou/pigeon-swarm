// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the shell: which message each state picks, and that the
//! English is the English of the design.

use crate::model::first_run::strings::{Notice, Tone};
use crate::model::shell::Link;
use crate::model::shell::link::can_retry;
use crate::model::shell::strings::{self, Line, NOT_BUILT, PersonNotice};
use crate::port::chat::{LinkState, StartFault};
use crate::test_probes::{english, user};
use crate::text::first_run::names;
use crate::text::history::settings;
use crate::text::shell::{
    add as add_keys, chat as chat_keys, home, not_built as not_built_keys, notice as notice_keys,
    side, trust as trust_keys,
};
use crate::text::{Key, KeyInfo, Language, Named, NoArgs, Part};

/// The sources of every word of the shell, the first run included.
const ALL_SOURCES: [(&str, &str); 4] = [
    (
        "messages/en/shell.ftl",
        include_str!("../../../../messages/en/shell.ftl"),
    ),
    (
        "messages/en/requests.ftl",
        include_str!("../../../../messages/en/requests.ftl"),
    ),
    (
        "messages/en/first-run.ftl",
        include_str!("../../../../messages/en/first-run.ftl"),
    ),
    (
        "messages/en/common.ftl",
        include_str!("../../../../messages/en/common.ftl"),
    ),
];

/// The English of a message with no name.
fn say(key: Key<NoArgs>) -> String {
    english().plain(key).to_string()
}

/// The English of a line, with `NAME` where a name goes.
fn said(line: Line) -> String {
    match line {
        Line::Plain(key) => say(key),
        Line::Named(key) => english()
            .sentence(key, &crate::text::Named, &[user("NAME")])
            .iter()
            .map(|part| match part {
                Part::Words(words) => words.as_str(),
                Part::Name(name) => name.as_str(),
            })
            .collect(),
    }
}

/// The English of a notice with no name.
fn notice_said(notice: Notice) -> (String, String) {
    (say(notice.title), say(notice.text))
}

/// The English of a notice that may name a person.
fn person_said(notice: PersonNotice) -> (String, String) {
    (said(notice.title), said(notice.text))
}

#[test]
fn no_text_gives_a_person_a_gender() {
    // The design drew one sample contact; a real contact can be anyone, so a
    // text names the person or says "them".
    for (file, source) in ALL_SOURCES {
        for line in source
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
        {
            let words = line
                .split(|c: char| !c.is_ascii_alphabetic())
                .map(str::to_ascii_lowercase);
            for word in words {
                assert!(
                    !matches!(word.as_str(), "her" | "hers" | "him" | "his" | "she" | "he"),
                    "{word:?} in {file}: {line}"
                );
            }
        }
    }
}

#[test]
fn every_state_of_the_link_has_its_status() {
    assert_eq!(say(strings::status(Link::Opening)), "Connecting…");
    for (state, text) in [
        (LinkState::Connected, "Connected"),
        (LinkState::Unreachable, "Cannot reach your node"),
        (
            LinkState::DeviceRemoved,
            "This device was removed from your account",
        ),
        (
            LinkState::Closed,
            "Your account is closed. Start Pigeon Swarm again.",
        ),
    ] {
        assert_eq!(say(strings::status(Link::Open(state))), text);
        assert_eq!(say(strings::link_state(state)), text);
    }
    assert_eq!(
        say(strings::status(Link::OpenFailed(StartFault::Refused))),
        "Not connected"
    );
}

#[test]
fn every_fault_of_the_open_has_its_notice() {
    for fault in [
        StartFault::NotOpen,
        StartFault::Unreachable,
        StartFault::Refused,
        StartFault::DeviceRemoved,
        StartFault::Closed,
        StartFault::Unclassified,
    ] {
        let notice = strings::start_fault(fault);
        let (title, text) = notice_said(notice);
        assert_ne!(title, "");
        assert!(!title.ends_with('.'), "{title}");
        assert!(text.ends_with('.'), "{text}");
        // A notice offers a new try only where one can help.
        assert_eq!(
            text.contains("try again") || text == "Try again.",
            can_retry(fault)
        );
    }
    assert_eq!(
        notice_said(strings::start_fault(StartFault::Unreachable)).0,
        "Cannot reach this node"
    );
    assert_eq!(strings::start_fault(StartFault::NotOpen).tone, Tone::Danger);
}

#[test]
fn the_count_of_unreadable_contacts_is_the_only_value_in_a_text() {
    // The one value that reaches a message is a number, and the message picks
    // its plural form.
    for (count, text) in [
        (0, "0 contacts cannot be read on this device"),
        (1, "1 contact cannot be read on this device"),
        (2, "2 contacts cannot be read on this device"),
        (3, "3 contacts cannot be read on this device"),
    ] {
        assert_eq!(
            english().words(side::UNREADABLE, &strings::unreadable(count)),
            text
        );
    }
}

#[test]
fn the_texts_of_the_design_are_kept_word_for_word() {
    for (key, design) in [
        (side::NO_CHATS, "No chats yet."),
        (side::DIRECT_MESSAGES, "Direct messages"),
        (home::QUIET_TITLE, "It is quiet in here"),
        (home::ADD_CONTACT, "Add a contact"),
        (home::SHARE_INVITE, "Share my invite"),
        (home::PUBLISH_USERNAME, "Publish my username"),
        (
            home::NOT_PUBLISHED_TITLE,
            "No username published from this device",
        ),
    ] {
        assert_eq!(say(key), design);
    }
    assert_eq!(strings::NOT_PUBLISHED.title, home::NOT_PUBLISHED_TITLE);
}

#[test]
fn every_part_that_is_not_built_says_what_it_is_in_words_of_its_own() {
    let mut named = std::collections::BTreeSet::new();
    for part in NOT_BUILT {
        let what = say(part.what);
        assert_ne!(what, "");
        assert!(!what.ends_with('.'), "{what}");
        assert!(named.insert(what.clone()), "{what}");
    }
    assert_eq!(named.len(), 18);
}

#[test]
fn every_refusal_of_the_add_flow_has_its_own_words() {
    use crate::model::shell::strings::add::{self, FindPlaced};
    use crate::port::chat::{AddFault, CardFault, FindFault, PasteFault};
    let finds = [
        FindFault::Format,
        FindFault::Suffix,
        FindFault::NotComplete,
        FindFault::Unreachable,
        FindFault::Refused,
        FindFault::Closed,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for fault in finds {
        let words = match add::find_fault(fault) {
            FindPlaced::Help(help) => say(help),
            FindPlaced::Note(note) => {
                let (title, text) = notice_said(note);
                format!("{title} {text}")
            }
        };
        assert!(seen.insert(words), "{fault:?} shares its words");
    }
    let pastes = [
        PasteFault::NotACard,
        PasteFault::TooLarge,
        PasteFault::Truncated,
        PasteFault::UnknownVersion,
        PasteFault::InvalidCount,
        PasteFault::Unusable,
        PasteFault::TrailingBytes,
        PasteFault::Closed,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for fault in pastes {
        let words = say(add::paste_fault(fault));
        assert!(words.ends_with('.'), "{fault:?}");
        assert!(seen.insert(words), "{fault:?} shares its words");
    }
    let adds = [
        AddFault::RecordsDidNotCheck,
        AddFault::OwnAccount,
        AddFault::Gone,
        AddFault::Unreachable,
        AddFault::Refused,
        AddFault::DeviceRemoved,
        AddFault::Store,
        AddFault::RequestUnreadable,
        AddFault::HistoryFull,
        AddFault::Closed,
        AddFault::Unclassified,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for fault in adds {
        assert!(
            seen.insert(say(add::add_fault(fault).title)),
            "{fault:?} shares its title"
        );
    }
    let cards = [
        CardFault::NotOpen,
        CardFault::Unreachable,
        CardFault::Refused,
        CardFault::Closed,
        CardFault::Unclassified,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for fault in cards {
        assert!(
            seen.insert(say(add::card_fault(fault).title)),
            "{fault:?} shares its title"
        );
    }
}

/// The values of the messages of the add flow (SEC-30 of the design notes):
/// each message that takes one, with the names of its values. A `name` is a
/// username or a name that the person typed or another person chose, and it is
/// drawn isolated; a `count` is a number. No refusal takes a value.
const ADD_FLOW_VALUES: [(&str, &[&str]); 23] = [
    (add_keys::ADD_NAMED.id(), &["name"]),
    (add_keys::NOT_UNIQUE.id(), &["name"]),
    (add_keys::RESULT_LINE.id(), &["count", "name"]),
    (trust_keys::NUMBER_WITH.id(), &["name"]),
    (trust_keys::SAME_NUMBER.id(), &["name"]),
    (trust_keys::TYPE_NUMBER.id(), &["name"]),
    (trust_keys::KEYS_CHANGED_TITLE.id(), &["name"]),
    (trust_keys::KEYS_CHANGED_VERIFIED_TEXT.id(), &["name"]),
    (trust_keys::KEYS_CHANGED_NOT_VERIFIED_TEXT.id(), &["name"]),
    (trust_keys::HOLD_BAR_TEXT.id(), &["name"]),
    (trust_keys::COMPARE_ROW_VERIFY.id(), &["name"]),
    (trust_keys::HELD_CONFIRM_ROW.id(), &["name"]),
    (trust_keys::BLOCK.id(), &["name"]),
    (trust_keys::DELETE.id(), &["name"]),
    (trust_keys::COMPARE_TITLE.id(), &["name"]),
    (trust_keys::COMPARE_INTRO.id(), &["name"]),
    (trust_keys::WHERE_TEXT.id(), &["name"]),
    (trust_keys::VERIFIED_DONE.id(), &["name"]),
    (trust_keys::MISMATCH_TITLE.id(), &["name"]),
    (trust_keys::MISMATCH_TEXT.id(), &["name"]),
    (trust_keys::NOT_A_CONTACT_TITLE.id(), &["name"]),
    (trust_keys::NOT_A_CONTACT_TEXT.id(), &["name"]),
    (trust_keys::NOT_CHANGED_TEXT.id(), &["name"]),
];

/// The messages the add flow draws from: its own, those of the trust in the
/// contact it adds, the shared notices and the names of the parts not built.
fn add_flow_messages() -> Vec<KeyInfo> {
    [
        add_keys::ALL,
        trust_keys::ALL,
        notice_keys::ALL,
        not_built_keys::ALL,
    ]
    .concat()
}

/// The ids for which `messages` and `list` differ: a message whose values are
/// not the ones the list gives it, and a listed one that is no message.
fn off_the_list(messages: &[KeyInfo], list: &[(&'static str, &[&str])]) -> Vec<&'static str> {
    let listed = |id: &str| list.iter().find(|row| row.0 == id).map(|row| row.1);
    let differs = messages.iter().filter(|message| {
        let values: Vec<&str> = message.declared.iter().map(|value| value.name).collect();
        values != listed(message.id).unwrap_or_default()
    });
    let stray = list
        .iter()
        .filter(|row| messages.iter().all(|message| message.id != row.0));
    differs
        .map(|message| message.id)
        .chain(stray.map(|row| row.0))
        .collect()
}

#[test]
fn every_message_of_the_add_flow_that_shows_a_value_is_on_the_list() {
    assert_eq!(
        off_the_list(&add_flow_messages(), &ADD_FLOW_VALUES),
        Vec::<&str>::new()
    );
}

#[test]
fn a_message_of_the_add_flow_that_is_missing_on_the_list_is_found() {
    // The control of the test above: each row taken off the list, a new
    // message with a value, a row with one value less and a stray row.
    let messages = add_flow_messages();
    for (place, (id, _)) in ADD_FLOW_VALUES.iter().enumerate() {
        let mut list = ADD_FLOW_VALUES.to_vec();
        list.remove(place);
        assert_eq!(off_the_list(&messages, &list), [*id]);
    }
    let mut more = messages.clone();
    more.push(KeyInfo::of::<Named>("planted"));
    assert_eq!(off_the_list(&more, &ADD_FLOW_VALUES), ["planted"]);
    let mut list = ADD_FLOW_VALUES.to_vec();
    list[2].1 = &["count"];
    assert_eq!(off_the_list(&messages, &list), [add_keys::RESULT_LINE.id()]);
    list = ADD_FLOW_VALUES.to_vec();
    list.push(("stray", &["name"]));
    assert_eq!(off_the_list(&messages, &list), ["stray"]);
}

#[test]
fn the_card_refusals_are_the_words_of_the_design() {
    use crate::model::shell::strings::add;
    use crate::port::chat::PasteFault;
    for (fault, design) in [
        (
            PasteFault::TooLarge,
            "That is too long to be a contact card. Copy only the card, with nothing before or after it, and try again.",
        ),
        (
            PasteFault::Truncated,
            "The card is cut short. Part of it is missing. Ask for the card again and copy all of it.",
        ),
        (
            PasteFault::UnknownVersion,
            "This card is from a version this app does not know. Ask your friend to update Pigeon Swarm and send a new card.",
        ),
        (
            PasteFault::InvalidCount,
            "The card does not say where to reach this person. Ask for a new card.",
        ),
        (
            PasteFault::TrailingBytes,
            "There is extra text after the card. Remove what comes after it and try again.",
        ),
    ] {
        assert_eq!(say(add::paste_fault(fault)), design);
    }
    // Not in the design, which ends "ask for their link": links are not built.
    assert_eq!(
        say(add_keys::NOT_FOUND),
        "No one has this username. Check the spelling, or ask for their contact card."
    );
    assert_eq!(
        say(add_keys::CARD_HELP),
        "Paste the card your friend sent you."
    );
    assert_eq!(say(add_keys::YOUR_CARD), "Your contact card");
}

#[test]
fn every_refusal_of_a_comparison_has_its_own_words() {
    use crate::model::shell::strings::trust;
    use crate::port::chat::NumberFault;
    let mut seen = std::collections::BTreeSet::new();
    for fault in [
        NumberFault::Mismatch,
        NumberFault::NotAContact,
        NumberFault::Retry,
        NumberFault::NotChanged,
        NumberFault::Closed,
        NumberFault::Unclassified,
    ] {
        let (title, _) = person_said(trust::number_fault(fault));
        assert!(seen.insert(title), "{fault:?} shares its title");
    }
    // `Contacts / refusals, compare numbers`, word for word.
    let not_changed = person_said(trust::number_fault(NumberFault::NotChanged));
    assert_eq!(not_changed.0, "There is nothing to confirm.");
    assert_eq!(
        not_changed.1,
        "NAME’s key has not changed since you last checked."
    );
    let mismatch = trust::number_fault(NumberFault::Mismatch);
    assert_eq!(
        person_said(mismatch).0,
        "That is not the number for you and NAME."
    );
    assert_eq!(mismatch.tone, Tone::Danger);
}

#[test]
fn a_trust_chip_says_verified_only_for_a_verified_contact() {
    use crate::model::shell::strings::trust::{self, ChipTone};
    use crate::port::chat::Trust;
    for state in [
        Trust::Verified,
        Trust::NotVerified,
        Trust::KeysChangedVerified,
        Trust::KeysChangedNotVerified,
    ] {
        let (tone, label) = trust::chip(state);
        let (_, verdict) = trust::verdict(state);
        assert_eq!(state == Trust::Verified, say(label) == "Verified");
        assert_eq!(state == Trust::Verified, tone == ChipTone::Ok);
        assert_eq!(
            state == Trust::Verified,
            say(verdict).starts_with("Verified")
        );
        assert_eq!(
            trust::keys_changed(state).is_some(),
            matches!(
                state,
                Trust::KeysChangedVerified | Trust::KeysChangedNotVerified
            )
        );
    }
}

#[test]
fn a_fingerprint_is_sixteen_digits_in_four_groups() {
    use crate::model::shell::strings::add;
    use crate::text::arguments::CountedNamed;
    assert_eq!(
        add::fingerprint(&"05a17c3e9b24f6d0".repeat(4)),
        "05A1 7C3E 9B24 F6D0"
    );
    // The line over the results says the count in the plural form of the
    // language and puts the typed text in its place.
    let line = |count: u64| -> String {
        english()
            .sentence(
                add_keys::RESULT_LINE,
                &CountedNamed { count },
                &[user("ada")],
            )
            .iter()
            .map(|part| match part {
                Part::Words(words) => words.as_str(),
                Part::Name(name) => name.as_str(),
            })
            .collect()
    };
    let after = " in the Public network. This search looks only in that network.";
    assert_eq!(line(1), format!("1 person named “ada”{after}"));
    assert_eq!(line(2), format!("2 people named “ada”{after}"));
    assert_eq!(line(0), format!("0 people named “ada”{after}"));
}

#[test]
fn every_refusal_of_a_send_has_its_own_words() {
    use crate::model::shell::strings::chat::send_fault;
    use crate::port::chat::SendFault;
    let faults = [
        SendFault::Paused,
        SendFault::RecordsDidNotCheck,
        SendFault::OwnAccount,
        SendFault::OutboxFull,
        SendFault::TooManyUnconfirmed,
        SendFault::Unreachable,
        SendFault::Refused,
        SendFault::DeviceRemoved,
        SendFault::NotSent,
        SendFault::ConversationFull,
        SendFault::HistoryFull,
        SendFault::NotSaved,
        SendFault::TooLong,
        SendFault::Empty,
        SendFault::Busy,
        SendFault::Closed,
        SendFault::Unclassified,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for fault in faults {
        let (title, text) = notice_said(send_fault(fault));
        assert_ne!(title, "", "{fault:?}");
        assert!(
            seen.insert(format!("{title} {text}")),
            "{fault:?} shares its words"
        );
    }
    // A refusal of the node can be tried again; one of the records cannot.
    assert!(
        notice_said(send_fault(SendFault::NotSent))
            .1
            .contains("Try again")
    );
    assert!(
        !notice_said(send_fault(SendFault::RecordsDidNotCheck))
            .1
            .contains("again")
    );
}

#[test]
fn every_reason_a_message_was_not_delivered_has_its_words() {
    use crate::model::shell::strings::chat::delivery_words;
    use crate::port::chat::{Delivery, NotDeliveredWhy};
    let more = |why| delivery_words(Delivery::NotDelivered(why), true).more;
    assert_eq!(more(None), None);
    let mut seen = std::collections::BTreeSet::new();
    for why in [
        NotDeliveredWhy::Expired,
        NotDeliveredWhy::AccountSealed,
        NotDeliveredWhy::ContactGone,
        NotDeliveredWhy::Unacknowledged,
        NotDeliveredWhy::HistoryGone,
    ] {
        let line = more(Some(why)).unwrap_or_else(|| panic!("{why:?} has no words"));
        assert!(seen.insert(said(line)), "{why:?} shares its words");
    }
}

#[test]
fn a_full_outbox_says_which_messages_fill_it_and_the_buttons_stay_the_same() {
    use crate::model::shell::strings::chat::send_fault;
    use crate::port::chat::SendFault;
    let waiting = notice_said(send_fault(SendFault::OutboxFull));
    let unconfirmed = notice_said(send_fault(SendFault::TooManyUnconfirmed));
    assert!(waiting.0.contains("waiting to send"), "{waiting:?}");
    assert!(unconfirmed.0.contains("no confirmation"), "{unconfirmed:?}");
    // It says that nothing went out, and "Try again" stays.
    assert_eq!(unconfirmed.1, say(chat_keys::NOTHING_WAS_SENT));
    assert_eq!(
        SendFault::TooManyUnconfirmed.retryable(),
        SendFault::OutboxFull.retryable()
    );
}

#[test]
fn a_send_whose_answer_never_came_never_says_that_nothing_was_sent() {
    use crate::model::shell::strings::chat::send_fault;
    use crate::port::chat::SendFault;
    let (title, text) = notice_said(send_fault(SendFault::Closed));
    assert_eq!(title, "It is not known whether this was sent.");
    assert!(!text.contains(&say(chat_keys::NOTHING_WAS_SENT)), "{text}");
    assert!(!SendFault::Closed.retryable());
}

#[test]
fn a_deletion_that_found_no_contact_and_a_closed_account_have_words_of_their_own() {
    use crate::model::shell::strings::delete::delete_fault;
    use crate::port::chat::DeleteFault;
    let store = delete_fault(DeleteFault::Store);
    assert_eq!(store, delete_fault(DeleteFault::Unclassified));
    assert_ne!(delete_fault(DeleteFault::NotAContact).text, store.text);
    assert_ne!(delete_fault(DeleteFault::Closed).text, store.text);
}

#[test]
fn every_fault_of_a_page_has_its_notice() {
    use crate::model::shell::strings::chat::{DAMAGED, history_fault};
    use crate::port::chat::HistoryFault;
    assert_eq!(history_fault(HistoryFault::Damaged), DAMAGED);
    assert_eq!(say(DAMAGED.text), "Sending is off for this chat.");
    for fault in [
        HistoryFault::Store,
        HistoryFault::Closed,
        HistoryFault::Unclassified,
    ] {
        let (title, text) = notice_said(history_fault(fault));
        assert_ne!(title, "");
        assert!(text.ends_with('.'));
    }
}

#[test]
fn the_texts_of_the_chat_design_are_kept_word_for_word() {
    assert_eq!(
        say(chat_keys::WAITING),
        "Waiting to send. Pigeon Swarm keeps trying while it is open and unlocked."
    );
    assert_eq!(say(chat_keys::SENT), "Sent");
    assert_eq!(
        said(Line::Named(chat_keys::NOT_DELIVERED)),
        "Not delivered. NAME may not have it."
    );
    assert_eq!(say(crate::text::common::words::TRY_AGAIN), "Try again");
    assert_eq!(say(chat_keys::COMPARE_NUMBER), "Compare number");
    assert_eq!(say(chat_keys::LOADING_OLDER), "Loading older messages…");
    assert_eq!(said(Line::Named(chat_keys::PLACEHOLDER)), "Message NAME");
}

#[test]
fn the_texts_of_a_contact_held_by_username_are_the_words_of_the_design() {
    use crate::model::shell::strings::chat::{HELD_CONFIRM, HELD_NOTE, HELD_PROFILE};
    assert_eq!(HELD_NOTE.tone, Tone::Info);
    let (title, text) = person_said(HELD_NOTE);
    assert_eq!(title, "NAME has not written back yet");
    assert_eq!(
        text,
        "Your messages go to NAME as a request. They can accept or ignore it. You are not told if they ignore it."
    );
    assert_eq!(
        say(chat_keys::HELD_PRIVATE),
        "Only you and the owner of this username can read what happens here."
    );
    let empty = said(Line::Named(chat_keys::HELD_EMPTY));
    assert_eq!(
        empty,
        "Say hello. NAME gets your first message as a request."
    );
    assert_eq!(
        say(HELD_CONFIRM.what),
        "Confirming a contact added by username"
    );
    assert_eq!(
        say(HELD_PROFILE.what),
        "The profile of a contact added by username"
    );
    assert_eq!(
        said(Line::Named(crate::text::shell::trust::HELD_CONFIRM_ROW)),
        "Confirm NAME"
    );
    assert_eq!(
        say(crate::text::shell::trust::HELD_PROFILE_LABEL),
        "Profile"
    );
    // No line of a held contact says it accepted, or that a message arrived.
    for words in [title, text, empty] {
        assert!(
            !words.contains("delivered") && !words.contains("read"),
            "{words}"
        );
    }
}

#[test]
fn no_text_promises_a_way_or_a_place_that_is_not_built() {
    use crate::model::first_run::strings::names;
    use crate::model::shell::strings::add;
    use crate::port::chat::AddFault;
    use crate::port::first_run::Findability;
    use crate::text::first_run as keys;
    // The built ways to add someone are a search by username or by full
    // username and the contact card: no invite link, and no QR code to scan.
    assert_eq!(
        names::find_text(Findability::NotPublished).map(say),
        Some("People can still add you with your contact card.".to_owned())
    );
    for findable in [
        Findability::NotPublished,
        Findability::FullUsernameOnly,
        Findability::ByName,
    ] {
        let words = format!(
            "{} {}",
            say(names::find_title(findable)),
            names::find_text(findable).map(say).unwrap_or_default()
        );
        assert!(!words.contains("link") && !words.contains("QR"), "{words}");
    }
    let help = say(keys::node::ADDRESS_HELP);
    assert!(!help.contains("QR"), "{help}");
    assert_eq!(
        say(add_keys::NOT_FOUND),
        "No one has this username. Check the spelling, or ask for their contact card."
    );
    assert_eq!(
        say(add::add_fault(AddFault::RecordsDidNotCheck).text),
        "Nobody was added. Ask for the person’s contact card instead."
    );
}

#[test]
fn the_first_run_names_the_page_where_the_names_change_as_the_menu_does() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let words = english().in_language(language);
        let body = words.plain(names::BODY).to_string();
        let menu = words.plain(settings::MENU_ACCOUNT).to_string();
        assert!(body.contains(&menu), "{menu}: {body}");
    }
}

#[test]
fn an_entry_out_of_date_has_the_words_of_the_design() {
    use crate::model::shell::strings::add;
    use crate::port::chat::AddFault;
    // `Contacts / refusals, find a person`, the Stale sheet, word for word.
    let (title, text) = notice_said(add::add_fault(AddFault::Gone));
    assert_eq!(title, "This entry is out of date.");
    assert_eq!(
        text,
        "Search again. The person may have changed their username."
    );
}

#[test]
fn every_fault_of_a_profile_has_the_notice_that_is_true_for_it() {
    use super::profile::FAULTS;
    use crate::model::shell::strings::profile::{read_fault, save_fault};
    use crate::port::profile::ProfileFault;
    use crate::text::profile::page;
    use crate::text::shell::notice;
    let device_removed = Notice::danger(
        notice::OPEN_DEVICE_REMOVED_TITLE,
        notice::OPEN_DEVICE_REMOVED_TEXT,
    );
    let own = |title, text| Notice::danger(title, text);
    let mut saved = std::collections::BTreeSet::new();
    for fault in FAULTS {
        let (want_save, want_read) = match fault {
            ProfileFault::Unreachable => (strings::TRANSPORT, None),
            ProfileFault::Closed => (strings::CLOSED, Some(strings::CLOSED)),
            ProfileFault::DeviceRemoved => (device_removed, Some(device_removed)),
            ProfileFault::Refused => (own(page::SAVE_REFUSED_TITLE, page::SAVE_REFUSED_TEXT), None),
            ProfileFault::Store => (own(page::SAVE_STORE_TITLE, page::SAVE_STORE_TEXT), None),
            ProfileFault::Busy => (own(page::SAVE_BUSY_TITLE, page::SAVE_BUSY_TEXT), None),
            ProfileFault::Stale => (
                Notice::warn(page::SAVE_STALE_TITLE, page::SAVE_STALE_TEXT),
                None,
            ),
            ProfileFault::NodeRefused => (
                own(page::SAVE_NODE_REFUSED_TITLE, page::SAVE_NODE_REFUSED_TEXT),
                None,
            ),
            ProfileFault::Unclassified => (
                own(page::SAVE_UNCLASSIFIED_TITLE, page::SAVE_UNCLASSIFIED_TEXT),
                None,
            ),
        };
        assert_eq!(save_fault(fault), want_save, "{fault:?}");
        // A read that failed says it could not be read, except for the faults
        // the shell already words.
        let want_read = want_read
            .unwrap_or_else(|| Notice::danger(page::NOT_READ_TITLE, notice::TRY_AGAIN_TEXT));
        assert_eq!(read_fault(fault), want_read, "{fault:?}");
        saved.insert(say(want_save.title));
    }
    // The save the node refused and the unclassified one share one title; the
    // rest differ.
    assert_eq!(saved.len(), FAULTS.len() - 1);
}

#[test]
fn no_text_of_the_app_or_of_the_first_run_has_a_straight_apostrophe() {
    for source in [
        include_str!("../../../../messages/en/shell.ftl"),
        include_str!("../../../../messages/en/first-run.ftl"),
        include_str!("../../../../messages/es/shell.ftl"),
        include_str!("../../../../messages/es/first-run.ftl"),
    ] {
        for line in source.lines().filter(|line| !line.starts_with('#')) {
            assert!(!line.contains('\''), "{line}");
        }
    }
}
