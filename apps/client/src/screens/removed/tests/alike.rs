// SPDX-License-Identifier: AGPL-3.0-only
//! The mark of two contacts with one name on a removed device, and the chip of a
//! name like a reserved one.

use super::{Run, stored};
use crate::port::chat::{ContactLine, ContactName, Direction, Trust};
use crate::port::doubles::chat::{contact, line, slice};
use crate::text::Language;

#[test]
fn a_removed_device_marks_the_rows_and_the_head_of_a_chat_with_one_name() {
    let script = || {
        let rows = vec![contact(1, "Ada"), contact(40, "ada"), contact(3, "Bruno")];
        stored(rows, slice(Vec::new()))
    };
    let html = Run::reading(script()).html();
    assert_eq!(html.matches("class=\"account-line\"").count(), 2, "{html}");
    for groups in ["0101", "2828"] {
        let line = format!("Account <span class=\"request-number\">{groups}</span> …</span>");
        assert_eq!(html.matches(&line).count(), 1, "{html}");
    }
    let html = Run::in_chat(script(), 0).html();
    let (_, head) = html.split_once("class=\"chat-who\"").expect("the head");
    let head = head.split("</header>").next().unwrap_or_default();
    assert!(head.contains("0101"), "{head}");
    // Nothing is written on this device, so nothing is said over a composer.
    assert!(!html.contains("note-slot"), "{html}");
}

#[test]
fn a_removed_device_says_not_official_in_the_row_and_the_head_until_a_contact_is_verified() {
    for (trust, count) in [(Trust::NotVerified, 1), (Trust::Verified, 0)] {
        let script = || {
            let row = ContactLine {
                name: ContactName::of_another("Support".to_owned(), true),
                trust,
                ..contact(1, "Support")
            };
            stored(vec![row], slice(Vec::new()))
        };
        for (language, label) in [
            (Language::ENGLISH, "Not official"),
            (Language::SPANISH, "No oficial"),
        ] {
            let html = Run::in_chat_in(script(), 0, language).html();
            for (from, to) in [
                ("class=\"side-list\"", "</aside>"),
                ("class=\"chat-head\"", "</header>"),
            ] {
                let (_, place) = html.split_once(from).expect("the place");
                let place = place.split(to).next().unwrap_or_default();
                assert_eq!(place.matches(label).count(), count, "{from}: {place}");
            }
        }
    }
}

#[test]
fn a_removed_device_has_the_chip_in_the_head_and_not_over_the_messages() {
    let row = ContactLine {
        name: ContactName::of_another("Support".to_owned(), true),
        ..contact(1, "Support")
    };
    let messages = vec![line(1, Direction::Received, "Write back today", 1_000)];
    let html = Run::in_chat(stored(vec![row], slice(messages)), 0).html();
    let (_, chat) = html.split_once("class=\"conversation\"").expect("the chat");
    let (head, stream) = chat.split_once("</header>").expect("the head");
    assert_eq!(head.matches("Not official").count(), 1, "{head}");
    assert!(stream.contains("Write back today"), "{stream}");
    assert!(stream.contains("Support"), "{stream}");
    assert!(!stream.contains("Not official"), "{stream}");
}
