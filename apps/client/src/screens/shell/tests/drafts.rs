// SPDX-License-Identifier: AGPL-3.0-only
//! What the composer keeps for each contact: its own element, so that the text
//! typed for one contact is never in the field of another.

use super::conversation::read;
use super::{Run, open_with_two};
use crate::model::shell::{Main, Shell};
use crate::port::doubles::chat::key;
use crate::screens::shell::handlers::row_form;

/// The shell with the two contacts of the tests and the conversation with the
/// first one open, its newest page read.
fn with_ada_open() -> Shell {
    Shell {
        main: Main::Conversation(read(Vec::new())),
        ..open_with_two()
    }
}

/// How many forms with a submit listener the page has made so far.
fn forms_made(run: &Run) -> usize {
    run.page.listener_count("submit")
}

#[test]
fn the_composer_of_another_contact_is_a_new_element() {
    let mut run = Run::at(with_ada_open());
    let before = forms_made(&run);
    // The conversation with the second contact: the composer there is at the
    // same generation as the one of the first, and must still be a new form.
    assert!(run.page.submit(&row_form(1), &[]));
    let Main::Conversation(chat) = run.model().main else {
        panic!("a conversation is open");
    };
    assert_eq!(chat.with, key(2));
    let after = forms_made(&run);
    assert!(
        after > before,
        "the composer form of {before} listeners was kept for another contact: {after}"
    );
}

#[test]
fn back_in_the_first_conversation_the_composer_is_a_new_empty_form() {
    let mut run = Run::at(with_ada_open());
    let at_start = forms_made(&run);
    assert!(run.page.submit(&row_form(1), &[]));
    let in_the_second = forms_made(&run);
    assert!(in_the_second > at_start);
    assert!(run.page.submit(&row_form(0), &[]));
    // Each way is a new form, so the field the person typed in is gone.
    assert!(forms_made(&run) > in_the_second);
    // The page holds no text for the field: nothing to show in it.
    let html = run.html();
    let from = html
        .find("<form id=\"shell-message\"")
        .expect("the composer");
    let composer = &html[from..html[from..]
        .find("</form>")
        .map_or(html.len(), |end| from + end)];
    assert!(composer.contains("composer-input"), "{composer}");
    assert!(!composer.contains("value="), "{composer}");
}

#[test]
fn the_composer_of_the_same_contact_stays_when_its_row_is_pressed_again() {
    // The control of the test above: the form is drawn anew for another
    // contact and for no other reason, so half-typed text is not wiped.
    let mut run = Run::at(with_ada_open());
    let before = forms_made(&run);
    assert!(run.page.submit(&row_form(0), &[]));
    assert_eq!(forms_made(&run), before);
}
