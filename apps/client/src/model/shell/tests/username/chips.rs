// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the own username that depend on its state: the chip, the
//! notice of what is not confirmed, and one text for each fault.

use std::collections::BTreeSet;

use super::*;
use crate::model::first_run::strings::names::find_title;
use crate::model::shell::strings::username::{
    Placed, choice_text, fault, held_chip, read_fault, standing_note,
};
use crate::model::shell::strings::{CLOSED, Line, PersonNotice, TRANSPORT};
use crate::test_probes::english;
use crate::text::look::ChipTone;
use crate::text::{Key, Named, NoArgs, Part, UserText};

/// The English of a message with no name.
fn say(key: Key<NoArgs>) -> String {
    english().plain(key).to_string()
}

/// The English of a line, with `NAME` in the place of a name.
fn said(line: Line) -> String {
    match line {
        Line::Plain(key) => say(key),
        Line::Named(key) => english()
            .sentence(key, &Named, &[UserText::new("NAME".to_owned())])
            .iter()
            .map(|part| match part {
                Part::Words(words) => words.to_string(),
                Part::Name(name) => name.as_str().to_owned(),
            })
            .collect(),
    }
}

/// Where the text of a fault stands, and its English title or line.
fn placed(why: UsernameFault) -> (&'static str, String) {
    let dialog = |notice: PersonNotice| said(notice.title);
    match fault(why) {
        Placed::Help(key) => ("help", say(key)),
        Placed::Note(notice) => ("note", say(notice.title)),
        Placed::TooSoon(hours) => ("too soon", hours.count.to_string()),
        Placed::Dialog(notice) => ("dialog", dialog(notice)),
    }
}

/// The faults with words of their own: the place of the text, and its title or
/// line. The hours of a change that comes too soon stand for its text.
const TABLE: [(UsernameFault, &str, &str); 24] = [
    (
        UsernameFault::TooShort,
        "help",
        "Use at least 3 characters.",
    ),
    (
        UsernameFault::TooLong,
        "help",
        "Use 24 characters or fewer.",
    ),
    (
        UsernameFault::Email,
        "help",
        "A username cannot be an email address. Choose a name without @.",
    ),
    (
        UsernameFault::Character,
        "help",
        "Use only the letters a to z, numbers, dot and underscore.",
    ),
    (
        UsernameFault::FirstLetter,
        "help",
        "Start with a letter from a to z.",
    ),
    (
        UsernameFault::EndsWithSeparator,
        "help",
        "Do not end with a dot or an underscore.",
    ),
    (
        UsernameFault::TwoSeparators,
        "help",
        "Put a letter or a number between two dots or underscores.",
    ),
    (
        UsernameFault::Phone,
        "help",
        "Use 6 digits or fewer, so that nobody takes your username for a phone number.",
    ),
    (
        UsernameFault::Reserved,
        "help",
        "That name is kept for Pigeon Swarm. Choose another one.",
    ),
    (UsernameFault::TooSoon { hours: 7 }, "too soon", "7"),
    (
        UsernameFault::Node(NodeFault::NewerHeld),
        "dialog",
        "Your node has a newer version",
    ),
    (
        UsernameFault::Node(NodeFault::TimeRefused),
        "dialog",
        "Your node did not accept your username",
    ),
    (
        UsernameFault::Node(NodeFault::NotAdmitted),
        "dialog",
        "Your node did not take this change",
    ),
    (
        UsernameFault::Node(NodeFault::NameKept),
        "dialog",
        "Your node does not allow this name",
    ),
    (
        UsernameFault::Node(NodeFault::NotAccepted),
        "dialog",
        "Your node did not accept your username",
    ),
    (
        UsernameFault::Node(NodeFault::AccountCap),
        "dialog",
        "Your account has no room for another change",
    ),
    (
        UsernameFault::Node(NodeFault::NodeLimit),
        "dialog",
        "Your node cannot take more accounts",
    ),
    (
        UsernameFault::Node(NodeFault::NetworkFull),
        "dialog",
        "Your node has no room for more usernames right now",
    ),
    (
        UsernameFault::Node(NodeFault::KeyFull),
        "dialog",
        "There is no room left for this name",
    ),
    (
        UsernameFault::RenameStopped(NodeFault::KeyFull),
        "dialog",
        "Your new username was not accepted",
    ),
    (
        UsernameFault::NoUsername,
        "note",
        "This device has no published username to change",
    ),
    (
        UsernameFault::Store,
        "note",
        "This device could not keep the change",
    ),
    (UsernameFault::Busy, "note", "Your username was not changed"),
    (UsernameFault::Unclassified, "note", "Something went wrong"),
];

#[test]
fn every_refusal_has_its_place_and_a_text_of_its_own() {
    let mut seen = BTreeSet::new();
    let mut words = Vec::new();
    for (why, place, text) in TABLE {
        assert_eq!(placed(why), (place, text.to_owned()), "{why:?}");
        // Two of them share a title, and no two share all their words.
        seen.insert(text);
        assert!(!words.contains(&fault(why)), "{why:?} shares its words");
        words.push(fault(why));
    }
    // The three that the shell words already, each with its own notice.
    assert_eq!(fault(UsernameFault::Unreachable), Placed::Note(TRANSPORT));
    assert_eq!(fault(UsernameFault::Closed), Placed::Note(CLOSED));
    let removed = placed(UsernameFault::DeviceRemoved);
    assert_eq!(removed.0, "note");
    for other in [
        UsernameFault::Unreachable,
        UsernameFault::Closed,
        UsernameFault::DeviceRemoved,
    ] {
        assert!(!seen.contains(placed(other).1.as_str()), "{other:?}");
    }
}

#[test]
fn the_chip_says_who_can_find_the_person_only_when_nothing_waits() {
    let chip = |held: Option<&OwnName>| {
        let chip = held_chip(held);
        (chip.tone, say(chip.words), chip.waiting)
    };
    assert_eq!(
        chip(None),
        (
            ChipTone::Quiet,
            "No username published from this device".to_owned(),
            false
        )
    );
    for (findable, tone, words) in [
        (
            Findable::ByName,
            ChipTone::Good,
            "Anyone can find you by this name",
        ),
        (
            Findable::FullUsernameOnly,
            ChipTone::Quiet,
            "Only people with your full username can find you",
        ),
        (Findable::NotPublished, ChipTone::Quiet, "Not published"),
    ] {
        for (standing, tone, words, waiting) in [
            (Standing::Confirmed, tone, words, false),
            (Standing::RenewalRefused, tone, words, false),
            (
                Standing::Waiting,
                ChipTone::Quiet,
                "Waiting for your node",
                true,
            ),
            (
                Standing::Renewing,
                ChipTone::Quiet,
                "Waiting for your node",
                true,
            ),
        ] {
            assert_eq!(
                chip(Some(&standing_name("sam", findable, standing))),
                (tone, words.to_owned(), waiting),
                "{findable:?} {standing:?}"
            );
        }
    }
}

#[test]
fn only_a_confirmed_username_has_no_notice() {
    assert_eq!(standing_note(Standing::Confirmed), None);
    let mut seen = BTreeSet::new();
    for standing in [
        Standing::Waiting,
        Standing::Renewing,
        Standing::RenewalRefused,
    ] {
        let title = standing_note(standing).map(|notice| say(notice.title));
        assert!(title.is_some());
        assert!(seen.insert(title), "{standing:?}");
    }
}

#[test]
fn a_read_that_failed_does_not_speak_of_a_change() {
    assert_eq!(read_fault(UsernameFault::Closed), CLOSED);
    for why in [
        UsernameFault::Store,
        UsernameFault::Unreachable,
        UsernameFault::Unclassified,
    ] {
        assert_eq!(
            say(read_fault(why).title),
            "Your username could not be read"
        );
    }
}

#[test]
fn each_choice_has_a_title_and_a_sentence_of_its_own() {
    let choices = [
        Findable::NotPublished,
        Findable::FullUsernameOnly,
        Findable::ByName,
    ];
    let titles: BTreeSet<String> = choices.map(|one| say(find_title(one))).into();
    let texts: BTreeSet<String> = choices.map(|one| say(choice_text(one))).into();
    assert_eq!((titles.len(), texts.len()), (3, 3));
}
