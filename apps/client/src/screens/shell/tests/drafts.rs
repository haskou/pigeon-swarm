// SPDX-License-Identifier: AGPL-3.0-only
//! What the composer keeps for each contact: its own element, so that the text
//! typed for one contact is never in the field of another. And what the page
//! says of a field: that it is empty or not, on the change only.

use super::conversation::{pending, read};
use super::{Run, open_with_two, sheet};
use crate::model::shell::{FieldWord, Main, PortAnswer, SendTicket, Shell, ShellEvent};
use crate::port::chat::SendFault;
use crate::port::doubles::chat::key;
use crate::screens::shell::conversation::EMPTY_MARK;
use crate::screens::shell::handlers::{FieldForm, row_form};
use crate::test_probes::{rule_body, visible};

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

/// What the page last said of the field of the open chat.
fn word(run: &Run) -> FieldWord {
    let Main::Conversation(chat) = run.model().main else {
        panic!("a conversation is open");
    };
    chat.field
}

/// The page says that the message field is empty, or that it is not.
fn say_empty(run: &mut Run, empty: bool) {
    run.page.send_to(EMPTY_MARK, "visible", visible(empty));
    run.page.redraw();
}

#[test]
fn the_field_says_when_it_is_filled_and_when_it_is_empty_again() {
    let mut run = Run::at(with_ada_open());
    let form = run.page.element(FieldForm::Message(key(1)).form());
    assert_eq!(word(&run), FieldWord::Nothing);
    say_empty(&mut run, true);
    let start = run.model();
    assert_eq!(word(&run), FieldWord::Empty(0));
    say_empty(&mut run, false);
    assert_eq!(word(&run), FieldWord::Filled(0));
    say_empty(&mut run, true);
    // The two reports leave nothing else in the model, and the form stays.
    assert_eq!(run.model(), start);
    assert_eq!(run.page.element(FieldForm::Message(key(1)).form()), form);
    // No listener of the page hears a key or an input: the field reports
    // nothing at a key press, and an event of the mark holds no text.
    let kinds: Vec<&str> = run.page.listener_kinds().into_iter().collect();
    assert_eq!(kinds, ["submit", "visible"]);
}

#[test]
fn the_mark_is_drawn_only_while_the_field_shows_its_placeholder() {
    let html = Run::at(with_ada_open()).html();
    let field = html.find("class=\"composer-input\"").expect("the field");
    let mark = html.find("class=\"empty-mark\"").expect("the mark");
    assert!(field < mark, "the sheet names a sibling after the field");
    let tag = &html[field..field + html[field..].find('>').expect("the end of the tag")];
    assert!(tag.contains("placeholder=\""), "{tag}");
    assert!(!tag.contains("placeholder=\"\""), "{tag}");
    let sheet = sheet();
    let hidden = rule_body(
        &sheet,
        ".composer-input:not(:placeholder-shown) ~ .empty-mark",
    )
    .expect("the rule that hides the mark");
    assert!(hidden.contains("display: none"), "{hidden}");
    let drawn = rule_body(&sheet, ".empty-mark").expect("the rule of the mark");
    // Beside the field it would leave the window with it, and an empty field out
    // of view would be told as filled: it stands in the corner of the shell,
    // which does not scroll, and no box between the two has a position.
    for part in [
        "position: absolute",
        "top: 0",
        "left: 0",
        "width: 1px",
        "height: 1px",
    ] {
        assert!(drawn.contains(part), "{part}: {drawn}");
    }
    let around = rule_body(&sheet, ".shell-body").expect("the rule of the shell");
    assert!(around.contains("position: relative"), "{around}");
    for class in [
        ".shell-columns",
        ".shell-main",
        ".conversation",
        ".composer-area",
        ".composer-box",
        ".composer",
    ] {
        let body = rule_body(&sheet, class).unwrap_or_else(|| panic!("the rule of {class}"));
        assert!(!body.contains("position:"), "{class}: {body}");
    }
}

#[test]
fn a_refused_text_leaves_a_filled_field_as_it_is_and_goes_into_an_empty_one() {
    for empty in [false, true] {
        let mut run = Run::at(pending(with_ada_open(), 6, "hola", None));
        let message = FieldForm::Message(key(1));
        say_empty(&mut run, empty);
        let before = run.page.element(message.form());
        run.apply(ShellEvent::Port(PortAnswer::Sent {
            to: key(1),
            ticket: SendTicket::new(6),
            answer: Err(SendFault::ConversationFull),
        }));
        let made_anew = run.page.element(message.form()) != before;
        assert_eq!(made_anew, empty);
        assert_eq!(run.html().contains("value=\"hola\""), empty);
        assert_eq!(run.model().pending_of(key(1)).len(), usize::from(!empty));
    }
}
