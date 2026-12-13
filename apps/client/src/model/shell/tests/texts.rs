// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the shell.

use crate::model::first_run::strings::Tone;
use crate::model::shell::Link;
use crate::model::shell::link::can_retry;
use crate::model::shell::strings::{self, NOT_BUILT};
use crate::port::chat::{LinkState, StartFault};

/// The source of the words.
const SOURCE: &str = include_str!("../strings.rs");
/// The source of the words of a conversation.
const CHAT_SOURCE: &str = include_str!("../strings/chat.rs");
/// The sources of every word of the shell, the first run included.
const ALL_SOURCES: [(&str, &str); 6] = [
    ("strings.rs", SOURCE),
    ("strings/chat.rs", CHAT_SOURCE),
    ("strings/add.rs", include_str!("../strings/add.rs")),
    ("strings/trust.rs", include_str!("../strings/trust.rs")),
    (
        "messages/en/first-run.ftl",
        include_str!("../../../../messages/en/first-run.ftl"),
    ),
    (
        "messages/en/common.ftl",
        include_str!("../../../../messages/en/common.ftl"),
    ),
];

#[test]
fn no_text_gives_a_person_a_gender() {
    // The design drew one sample contact; a real contact can be anyone, so a
    // text names the person or says "them".
    for (file, source) in ALL_SOURCES {
        for line in source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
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
    assert_eq!(strings::status(Link::Opening), "Connecting…");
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
        assert_eq!(strings::status(Link::Open(state)), text);
        assert_eq!(strings::link_state(state), text);
    }
    assert_eq!(
        strings::status(Link::OpenFailed(StartFault::Refused)),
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
        assert_ne!(notice.title, "");
        assert!(!notice.title.ends_with('.'), "{}", notice.title);
        assert!(notice.text.ends_with('.'), "{}", notice.text);
        // A notice offers a new try only where one can help.
        assert_eq!(
            notice.text.contains("try again") || notice.text == "Try again.",
            can_retry(fault)
        );
    }
    assert_eq!(
        strings::start_fault(StartFault::Unreachable).title,
        "Cannot reach this node"
    );
    assert_eq!(strings::start_fault(StartFault::NotOpen).tone, Tone::Danger);
}

#[test]
fn the_count_of_unreadable_contacts_is_the_only_value_in_a_text() {
    assert_eq!(
        strings::unreadable(1),
        "1 contact cannot be read on this device"
    );
    assert_eq!(
        strings::unreadable(3),
        "3 contacts cannot be read on this device"
    );
    assert_eq!(SOURCE.matches("format!").count(), 1);
}

#[test]
fn the_texts_of_the_design_are_kept_word_for_word() {
    for (text, design) in [
        (strings::NO_CHATS, "No chats yet."),
        (strings::DIRECT_MESSAGES, "Direct messages"),
        (strings::QUIET_TITLE, "It is quiet in here"),
        (strings::ADD_CONTACT, "Add a contact"),
        (strings::SHARE_INVITE, "Share my invite"),
        (strings::PUBLISH_USERNAME, "Publish my username"),
        (
            strings::NOT_PUBLISHED.title,
            "Your username is not published",
        ),
    ] {
        assert_eq!(text, design);
    }
}

#[test]
fn every_part_that_is_not_built_says_what_it_is_in_words_of_its_own() {
    let mut named = std::collections::BTreeSet::new();
    for part in NOT_BUILT {
        assert_ne!(part.what, "");
        assert!(!part.what.ends_with('.'), "{}", part.what);
        assert!(named.insert(part.what), "{}", part.what);
    }
    assert_eq!(named.len(), 15);
}

#[test]
fn every_refusal_of_the_add_flow_has_its_own_words() {
    use crate::model::shell::strings::add::{self, FindPlaced};
    use crate::port::chat::{AddFault, CardFault, FindFault, PasteFault};
    let finds = [
        FindFault::Format,
        FindFault::FullHandle,
        FindFault::NotComplete,
        FindFault::Unreachable,
        FindFault::Refused,
        FindFault::Closed,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for fault in finds {
        let words = match add::find_fault(fault) {
            FindPlaced::Help(help) => help.to_owned(),
            FindPlaced::Note(note) => format!("{} {}", note.title, note.text),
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
        let note = add::paste_fault(fault);
        assert!(note.text.ends_with('.'), "{fault:?}");
        assert!(seen.insert(note.title), "{fault:?} shares its title");
    }
    let adds = [
        AddFault::RecordsDidNotCheck,
        AddFault::OwnAccount,
        AddFault::Gone,
        AddFault::Unreachable,
        AddFault::Refused,
        AddFault::DeviceRemoved,
        AddFault::Store,
        AddFault::Closed,
        AddFault::Unclassified,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for fault in adds {
        assert!(
            seen.insert(add::add_fault(fault).title),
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
            seen.insert(add::card_fault(fault).title),
            "{fault:?} shares its title"
        );
    }
}

#[test]
fn the_card_refusals_are_the_words_of_the_design() {
    use crate::model::shell::strings::add;
    use crate::port::chat::PasteFault;
    for (fault, title, text) in [
        (
            PasteFault::TooLarge,
            "That is too long to be a contact card.",
            "Copy only the card, with nothing before or after it, and try again.",
        ),
        (
            PasteFault::Truncated,
            "The card is cut short.",
            "Part of it is missing. Ask for the card again and copy all of it.",
        ),
        (
            PasteFault::UnknownVersion,
            "This card is from a version this app does not know.",
            "Ask your friend to update Pigeon Swarm and send a new card.",
        ),
        (
            PasteFault::InvalidCount,
            "The card does not say where to reach this person.",
            "Ask for a new card.",
        ),
        (
            PasteFault::TrailingBytes,
            "There is extra text after the card.",
            "Remove what comes after it and try again.",
        ),
    ] {
        let note = add::paste_fault(fault);
        assert_eq!((note.title, note.text), (title, text));
        assert_eq!(note.tone, Tone::Danger);
    }
    // Not in the design, which ends "ask for their link": links are not built.
    assert_eq!(
        add::NOT_FOUND,
        "No one has this username. Check the spelling, or ask for their contact card."
    );
    assert_eq!(add::CARD_HELP, "Paste the card your friend sent you.");
    assert_eq!(add::YOUR_CARD, "Your contact card");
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
        let notice = trust::number_fault(fault);
        assert!(seen.insert(notice.title.before.to_owned() + notice.title.after.unwrap_or("")));
    }
    // `Contacts / refusals, compare numbers`, word for word.
    let not_changed = trust::number_fault(NumberFault::NotChanged);
    assert_eq!(not_changed.title.before, "There is nothing to confirm.");
    assert_eq!(not_changed.title.after, None);
    assert_eq!(not_changed.text.before, "");
    assert_eq!(
        not_changed.text.after,
        Some("’s key has not changed since you last checked.")
    );
    let mismatch = trust::number_fault(NumberFault::Mismatch);
    assert_eq!(mismatch.title.before, "That is not the number for you and ");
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
        assert_eq!(state == Trust::Verified, label == "Verified");
        assert_eq!(state == Trust::Verified, tone == ChipTone::Ok);
        assert_eq!(state == Trust::Verified, verdict.starts_with("Verified"));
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
    assert_eq!(
        add::fingerprint(&"05a17c3e9b24f6d0".repeat(4)),
        "05A1 7C3E 9B24 F6D0"
    );
    assert_eq!(add::result_line(1).0, "1 person named “");
    assert_eq!(add::result_line(2).0, "2 people named “");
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
        let notice = send_fault(fault);
        assert_ne!(notice.title.before, "", "{fault:?}");
        let words = format!("{:?} {:?}", notice.title, notice.text);
        assert!(seen.insert(words), "{fault:?} shares its words");
    }
    // A refusal of the node can be tried again; one of the records cannot.
    assert!(
        send_fault(SendFault::NotSent)
            .text
            .before
            .contains("Try again")
    );
    assert!(
        !send_fault(SendFault::RecordsDidNotCheck)
            .text
            .before
            .contains("again")
    );
}

#[test]
fn every_reason_a_message_was_not_delivered_has_its_words() {
    use crate::model::shell::strings::chat::not_delivered_why;
    use crate::port::chat::NotDeliveredWhy;
    assert_eq!(not_delivered_why(NotDeliveredWhy::Unreachable), None);
    let mut seen = std::collections::BTreeSet::new();
    for why in [
        NotDeliveredWhy::Expired,
        NotDeliveredWhy::Revoked,
        NotDeliveredWhy::AccountSealed,
        NotDeliveredWhy::DeviceNotActive,
        NotDeliveredWhy::ContactGone,
        NotDeliveredWhy::Unacknowledged,
        NotDeliveredWhy::HistoryGone,
    ] {
        let words = not_delivered_why(why).unwrap_or_else(|| panic!("{why:?} has no words"));
        assert!(
            seen.insert(format!("{words:?}")),
            "{why:?} shares its words"
        );
    }
}

#[test]
fn every_fault_of_a_page_has_its_notice() {
    use crate::model::shell::strings::chat::{DAMAGED, history_fault};
    use crate::port::chat::HistoryFault;
    assert_eq!(history_fault(HistoryFault::Damaged), DAMAGED);
    assert_eq!(DAMAGED.text, "Sending is off for this chat.");
    for fault in [
        HistoryFault::Store,
        HistoryFault::Closed,
        HistoryFault::Unclassified,
    ] {
        let notice = history_fault(fault);
        assert_ne!(notice.title, "");
        assert!(notice.text.ends_with('.'));
    }
}

#[test]
fn the_texts_of_the_chat_design_are_kept_word_for_word() {
    use crate::model::shell::strings::chat::{
        COMPARE_NUMBER, LOADING_OLDER, NOT_DELIVERED, PLACEHOLDER, SENT, TRY_AGAIN, WAITING,
    };
    assert_eq!(
        WAITING,
        "Waiting to send. It goes out as soon as a node is reachable."
    );
    assert_eq!(SENT, "Sent");
    assert_eq!(NOT_DELIVERED.before, "Not delivered. ");
    assert_eq!(NOT_DELIVERED.after, Some(" may not have it."));
    assert_eq!(TRY_AGAIN, "Try again");
    assert_eq!(COMPARE_NUMBER, "Compare number");
    assert_eq!(LOADING_OLDER, "Loading older messages…");
    assert_eq!(PLACEHOLDER.before, "Message ");
    // No text of a conversation is built by `format!`: a name goes into a slot.
    assert_eq!(CHAT_SOURCE.matches("format!").count(), 0);
}

#[test]
fn the_texts_of_a_contact_held_by_username_are_the_words_of_the_design() {
    use crate::model::shell::strings::chat::{
        HELD_CONFIRM, HELD_EMPTY, HELD_NOTE, HELD_PRIVATE, HELD_PROFILE,
    };
    use crate::model::shell::strings::trust::{HELD_CONFIRM_ROW, HELD_PROFILE_LABEL};
    assert_eq!(HELD_NOTE.tone, Tone::Info);
    assert_eq!(HELD_NOTE.title.before, "");
    assert_eq!(HELD_NOTE.title.after, Some(" has not written back yet"));
    assert_eq!(HELD_NOTE.text.before, "Your messages go to ");
    assert_eq!(
        HELD_NOTE.text.after,
        Some(" as a request. They can accept or ignore it. You are not told if they ignore it.")
    );
    assert_eq!(
        HELD_PRIVATE,
        "Only you and the owner of this username can read what happens here."
    );
    assert_eq!(HELD_EMPTY.before, "Say hello. ");
    assert_eq!(
        HELD_EMPTY.after,
        Some(" gets your first message as a request.")
    );
    assert_eq!(HELD_CONFIRM.what, "Confirming a contact added by username");
    assert_eq!(
        HELD_PROFILE.what,
        "The profile of a contact added by username"
    );
    assert_eq!(HELD_CONFIRM_ROW.before, "Confirm ");
    assert_eq!(HELD_PROFILE_LABEL, "Profile");
    // No line of a held contact says it accepted, or that a message arrived.
    for words in [
        HELD_NOTE.title.after,
        HELD_NOTE.text.after,
        HELD_EMPTY.after,
    ] {
        let words = words.unwrap_or_default();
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
    use crate::test_probes::english;
    use crate::text::first_run as keys;
    let say = |key| english().plain(key);
    // The built way to add someone is the contact card: no invite link, no
    // QR code, and no search of a full username in this client.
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
        add::NOT_FOUND,
        "No one has this username. Check the spelling, or ask for their contact card."
    );
    assert_eq!(
        add::add_fault(AddFault::RecordsDidNotCheck).text,
        "Nobody was added. Ask for the person’s contact card instead."
    );
    // The settings where the names change later are not built.
    let body = say(keys::names::BODY);
    assert!(!body.contains("My account"), "{body}");
}

#[test]
fn an_entry_out_of_date_has_the_words_of_the_design() {
    use crate::model::shell::strings::add;
    use crate::port::chat::AddFault;
    // `Contacts / refusals, find a person`, the Stale sheet, word for word.
    let gone = add::add_fault(AddFault::Gone);
    assert_eq!(gone.title, "This entry is out of date.");
    assert_eq!(
        gone.text,
        "Search again. The person may have changed their username."
    );
}
