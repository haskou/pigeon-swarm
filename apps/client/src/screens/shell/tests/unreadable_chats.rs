// SPDX-License-Identifier: AGPL-3.0-only
//! The line of the side column on the chats this device cannot read.

use pigeon_platform::utc_offset::UtcOffset;

use super::{Run, held, open, open_with_two, say};
use crate::model::shell::Shell;
use crate::model::shell::strings::unreadable;
use crate::port::chat::ContactsCursor;
use crate::port::first_run::Tier;
use crate::test_probes::{catalogue, english};
use crate::text::Language;
use crate::text::shell::side;

/// The page of `shell` in `language`.
fn drawn(shell: Shell, language: Language) -> String {
    let tier = Some(Tier::SystemLogin);
    Run::in_language(shell, held(), tier, UtcOffset::UTC, catalogue().0, language).html()
}

/// The shell with two contacts, `chats` chats and `contacts` contacts that
/// cannot be read.
fn with_unreadable(chats: usize, contacts: usize) -> Shell {
    let mut shell = open_with_two();
    shell.chats.unreadable = chats;
    shell.contacts.unreadable = contacts;
    shell
}

/// The line `text` as the page has it.
fn line(text: &str) -> String {
    format!("<p class=\"side-unreadable\">{text}</p>")
}

#[test]
fn the_side_column_says_how_many_chats_this_device_cannot_read() {
    for (language, one, two) in [
        (
            Language::DEFAULT,
            "1 chat cannot be read on this device",
            "2 chats cannot be read on this device",
        ),
        (
            Language::SPANISH,
            "1 chat no se puede leer en este dispositivo",
            "2 chats no se pueden leer en este dispositivo",
        ),
    ] {
        for (count, text) in [(1, one), (2, two)] {
            let html = drawn(with_unreadable(count, 0), language);
            assert!(html.contains(&line(text)), "{text}: {html}");
            assert_eq!(html.matches("side-unreadable").count(), 1, "{html}");
        }
        let html = drawn(with_unreadable(0, 0), language);
        assert!(!html.contains("side-unreadable"), "{html}");
    }
}

#[test]
fn the_chats_and_the_contacts_that_cannot_be_read_have_a_line_each() {
    let html = drawn(with_unreadable(1, 2), Language::DEFAULT);
    let chats = html.find(&line("1 chat cannot be read on this device"));
    let contacts = html.find(&line("2 contacts cannot be read on this device"));
    assert!(chats.is_some() && chats < contacts, "{html}");
}

#[test]
fn no_list_says_that_there_is_no_chat_while_one_cannot_be_read_or_can_follow() {
    let says_none = |shell| drawn(shell, Language::DEFAULT).contains(&say(side::NO_CHATS));
    assert!(says_none(open()));
    let mut hidden = open();
    hidden.chats.unreadable = 1;
    assert!(!says_none(hidden));
    let mut paged = open();
    paged.chats.more = Some(ContactsCursor::new(1));
    assert!(!says_none(paged));
}

#[test]
fn the_count_is_the_only_value_of_the_line() {
    let words = english();
    for (count, text) in [
        (0, "0 chats cannot be read on this device"),
        (1, "1 chat cannot be read on this device"),
        (3, "3 chats cannot be read on this device"),
    ] {
        assert_eq!(
            words.words(side::UNREADABLE_CHATS, &unreadable(count)),
            text
        );
    }
}
