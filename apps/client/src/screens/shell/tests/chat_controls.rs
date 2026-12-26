// SPDX-License-Identifier: AGPL-3.0-only
//! The controls a conversation draws: the closed list of the design, in every
//! state of a conversation.

use std::collections::BTreeSet;

use super::conversation::{every_state, pending, talking};
use super::unsent::left_with;
use super::{Run, say};
use crate::model::shell::{Main, Shell};
use crate::port::chat::DeviceLineKind;
use crate::port::doubles::chat::key;
use crate::screens::shell::handlers::{FieldForm, ShellControl, device_line_form};
use crate::test_probes::english;
use crate::text::arguments::Counted;
use crate::text::common::words as common;
use crate::text::cut::LINES_PER_PIECE;
use crate::text::history::full;
use crate::text::shell::{chat, contact_devices};

/// Every state of the shell that shows a conversation in the main pane, a long
/// own message whose send runs, and one of an earlier run that was not sent.
fn conversations() -> Vec<(String, Shell)> {
    let long = "a line\n".repeat(LINES_PER_PIECE + 1);
    let sending = pending(talking(), 0, &long, None);
    every_state()
        .into_iter()
        .chain([
            ("sending a long message".to_owned(), sending),
            ("a long message not sent".to_owned(), left_with(&[&long])),
        ])
        .filter(|(_, shell)| matches!(shell.main(), Main::Conversation(_)))
        .collect()
}

/// The conversation of `html`, from its opening tag to its closing one. The
/// section holds no other section.
fn conversation_of(html: &str) -> &str {
    let start = html
        .find("<section class=\"conversation\"")
        .unwrap_or_else(|| panic!("no conversation in {html}"));
    let rest = &html[start..];
    let end = rest
        .find("</section>")
        .unwrap_or_else(|| panic!("an open conversation in {html}"));
    &rest[..end]
}

/// One opening tag: its name and the text of its attributes.
struct Tag<'a> {
    name: &'a str,
    attributes: &'a str,
}

/// The opening tags of `html`, in order. The page escapes every text of a
/// person, so a `<` here always starts a tag the client drew.
fn tags_of(html: &str) -> Vec<Tag<'_>> {
    html.split('<')
        .skip(1)
        .filter(|piece| !piece.starts_with('/'))
        .filter_map(|piece| {
            let inside = piece.split('>').next()?;
            let (name, attributes) = inside.split_once(' ').unwrap_or((inside, ""));
            Some(Tag {
                name: name.trim_end_matches('/'),
                attributes,
            })
        })
        .collect()
}

/// The value of the attribute `name` in `attributes`, if it is there.
fn attribute<'a>(attributes: &'a str, name: &str) -> Option<&'a str> {
    let (_, rest) = attributes.split_once(&format!("{name}=\""))?;
    rest.split('"').next()
}

/// The accessible name of each button of `html`: its `aria-label`, else the
/// words inside it.
fn button_names(html: &str) -> Vec<String> {
    html.split("<button")
        .skip(1)
        .filter_map(|piece| {
            let (opening, rest) = piece.split_once('>')?;
            if let Some(label) = attribute(opening, "aria-label") {
                return Some(label.to_owned());
            }
            let inside = rest.split("</button>").next()?;
            let mut words = String::new();
            let mut in_tag = false;
            for character in inside.chars() {
                match character {
                    '<' => in_tag = true,
                    '>' => in_tag = false,
                    other if !in_tag => words.push(other),
                    _ => {}
                }
            }
            Some(words)
        })
        .collect()
}

/// The id of a form with the number of its message cut off: "Try again" has
/// one form for each message.
fn kind_of_form(id: &str) -> &str {
    id.trim_end_matches(|character: char| character.is_ascii_digit())
}

/// One control of the design.
struct Designed {
    /// Its form, as [`kind_of_form`] names it.
    form: String,
    /// The names its button has in the states of a conversation.
    names: Vec<String>,
}

/// The controls of the design, each beside the frame of `design/client/nest`
/// that draws it. A control that no frame draws gets no row here.
fn designed() -> Vec<Designed> {
    let named = |form: &str, names: Vec<String>| Designed {
        form: form.to_owned(),
        names,
    };
    let fixed = |control: ShellControl, names| named(control.form().expect("a fixed form"), names);
    let new = |count| {
        english()
            .words(chat::NEW_COUNT, &Counted { count })
            .to_string()
    };
    vec![
        // "Chat / conversation, text only".
        named(FieldForm::Message(key(1)).form(), vec![say(chat::SEND)]),
        fixed(ShellControl::ChatDetails, vec![say(chat::CHAT_DETAILS)]),
        // "NW-02c more new messages than the page holds".
        fixed(ShellControl::Older, vec![say(chat::SHOW_OLDER)]),
        // "NW-03 reading older ones, nothing came" and "NW-04 reading older
        // ones, two came"; above 99 the button has words with no number.
        fixed(
            ShellControl::Newest,
            vec![say(chat::NEWEST), new(2), say(chat::NEW_MANY)],
        ),
        // "NW-05 cut", for a stored message and for one whose send runs.
        named("shell-more-", vec![say(chat::CUT_MORE)]),
        named("shell-more-pending-", vec![say(chat::CUT_MORE)]),
        named("shell-more-unsent-", vec![say(chat::CUT_MORE)]),
        // "Chat / keys changed", and the warning of "Chat / keys changed, not
        // verified".
        fixed(ShellControl::Compare, vec![say(chat::COMPARE_NUMBER)]),
        // "Chat / delivery states": under a message that was not delivered,
        // and under one that was not sent.
        named("shell-retry-", vec![say(common::TRY_AGAIN)]),
        named("shell-retry-pending-", vec![say(common::TRY_AGAIN)]),
        // "CD-01" to "CD-04c": on the line about a device of the contact that
        // was removed, and on the one about a device that was added.
        named(
            device_line_form(DeviceLineKind::Removed),
            vec![say(contact_devices::CLOSE)],
        ),
        named(
            device_line_form(DeviceLineKind::Added),
            vec![say(contact_devices::CLOSE)],
        ),
        named("shell-retry-unsent-", vec![say(common::TRY_AGAIN)]),
        // In the same row: a message that was not sent goes at one press
        // (`docs/security/desktop-client.md`, rule 30).
        named("shell-delete-pending-", vec![say(chat::UNSENT_DELETE)]),
        named("shell-delete-unsent-", vec![say(chat::UNSENT_DELETE)]),
        // "History / send refused, chat full" and "History / send refused,
        // history of the device full".
        fixed(ShellControl::EraseThis, vec![say(full::ACTION_DELETE_THIS)]),
        fixed(ShellControl::ErasePick, vec![say(full::ACTION_DELETE_ANY)]),
        fixed(ShellControl::KeepFewer, vec![say(full::ACTION_KEEP)]),
    ]
}

#[test]
fn a_conversation_draws_the_controls_of_the_design_and_no_other() {
    let (mut forms, mut buttons) = (BTreeSet::new(), BTreeSet::new());
    let designed = designed();
    let designed_forms: BTreeSet<String> = designed.iter().map(|one| one.form.clone()).collect();
    let designed_buttons: BTreeSet<String> =
        designed.into_iter().flat_map(|one| one.names).collect();
    for (name, shell) in conversations() {
        let html = Run::at(shell).html();
        let section = conversation_of(&html);
        let tags = tags_of(section);
        // An attachment, a photo, an emoji, a sticker, a call or a voice
        // message would each need one of these: a file or a second text
        // field, a link, a menu, a picture, a clip or a canvas.
        for tag in &tags {
            assert!(
                [
                    "section", "header", "div", "span", "p", "h2", "h3", "article", "form",
                    "button", "input", "svg", "path", "circle", "rect", "line", "polyline", "g",
                    "bdi",
                ]
                .contains(&tag.name),
                "{name}: <{}> in {section}",
                tag.name
            );
        }
        let inputs: Vec<&Tag> = tags.iter().filter(|tag| tag.name == "input").collect();
        assert!(inputs.len() <= 1, "{name}: {} inputs", inputs.len());
        for input in inputs {
            assert_eq!(
                attribute(input.attributes, "type"),
                Some("text"),
                "{name}: {}",
                input.attributes
            );
            assert_eq!(
                attribute(input.attributes, "class"),
                Some("composer-input"),
                "{name}: {}",
                input.attributes
            );
        }
        for tag in tags.iter().filter(|tag| tag.name == "form") {
            let id = attribute(tag.attributes, "id")
                .unwrap_or_else(|| panic!("{name}: a form with no id: {}", tag.attributes));
            let kind = kind_of_form(id).to_owned();
            assert!(
                designed_forms.contains(&kind),
                "{name}: the form {id:?} is not in the design"
            );
            forms.insert(kind);
        }
        for button in button_names(section) {
            assert!(
                designed_buttons.contains(&button),
                "{name}: the button {button:?} is not in the design"
            );
            buttons.insert(button);
        }
    }
    // Every control of the design shows in some state: the list is not
    // checked against nothing.
    assert_eq!(forms, designed_forms);
    assert_eq!(buttons, designed_buttons);
}

#[test]
fn the_composer_takes_text_and_has_one_send_button() {
    for (name, shell) in conversations() {
        let html = Run::at(shell).html();
        let section = conversation_of(&html);
        let composers = section.matches("class=\"composer\"").count();
        let sends = button_names(section)
            .iter()
            .filter(|button| **button == say(chat::SEND))
            .count();
        assert_eq!(composers, sends, "{name}: {section}");
        assert!(composers <= 1, "{name}: {section}");
    }
}
