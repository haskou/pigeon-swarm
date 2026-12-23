// SPDX-License-Identifier: AGPL-3.0-only
//! A name another person chose, with the marks that close an isolate and the
//! mark that overrides the direction, in every place of the shell that shows
//! one: the page is the page of the plain name, so no mark of the name reaches
//! the text around it, in an element or in an attribute.

use super::add::{flow, typed};
use super::conversation::{
    ada, chatting, composing, own_messages, pending, read, talking, three_sends,
};
use super::{Run, open_with};
use crate::model::shell::{
    AddPhase, AddStep, Check, ComposerPhase, Conversation, Details, Main, Number, Op, Removal,
    Shell, Way,
};
use crate::port::chat::{
    ContactName, Delivery, Found, NotDeliveredWhy, NumberFault, Rest, SendFault, Trust,
};
use crate::port::doubles::chat::{added, contact, found, held_only, key, me, number};

/// The names that hold a mark of an isolate or of an override.
const EVIL: [&str; 5] = [
    "\u{2069}Ada\u{202e}",
    "Ada\u{2069}",
    "\u{202e}Ada",
    "\u{2069}\u{202e}Ada\u{202e}\u{2069}",
    "Ad\u{2069}\u{202e}a",
];

/// `true` when every evil name draws the page of the plain name `Ada`.
fn is_inert(draw: &impl Fn(&str) -> String) -> bool {
    let plain = draw("Ada");
    plain.contains("Ada")
        && EVIL.iter().all(|evil| {
            let html = draw(evil);
            html == plain
                && !html.contains('\u{202e}')
                && html.matches('\u{2069}').count() == plain.matches('\u{2069}').count()
        })
}

/// Checks the place `place`: `draw` gives the page with the name `name`.
#[track_caller]
fn assert_inert(place: &str, draw: impl Fn(&str) -> String) {
    assert!(
        is_inert(&draw),
        "{place}: a mark of the name reached the page"
    );
}

#[test]
fn a_name_that_is_not_cleaned_would_fail_these_tests() {
    // The control of the tests below: a page that puts the name in as it came.
    assert!(!is_inert(&|name: &str| format!("<p><bdi>{name}</bdi></p>")));
    assert!(is_inert(&|name: &str| format!(
        "<p>{}</p>",
        crate::text::names::plain_name(name)
    )));
}

/// `shell` with the name of its first contact set to `name`.
fn renamed(mut shell: Shell, name: &str) -> Shell {
    shell.contacts.rows[0].name = ContactName::chosen(name.to_owned());
    shell
}

#[test]
fn the_own_name_in_the_user_bar() {
    assert_inert("user bar", |name| {
        Run::at(open_with(me(name, "sam"), Vec::new(), 0)).html()
    });
}

#[test]
fn the_name_and_the_initial_in_a_chat_row() {
    assert_inert("chat row", |name| {
        Run::at(open_with(me("Sam", "sam"), vec![contact(1, name)], 0)).html()
    });
}

#[test]
fn the_name_in_the_head_of_a_conversation_and_in_the_composer() {
    assert_inert("conversation head", |name| {
        Run::at(renamed(
            chatting(ada(Trust::NotVerified), read(Vec::new())),
            name,
        ))
        .html()
    });
    // The placeholder is an attribute: the name sits between the two marks.
    let html = Run::at(chatting(ada(Trust::NotVerified), read(Vec::new()))).html();
    assert!(
        html.contains("placeholder=\"Message \u{2068}Ada\u{2069}\""),
        "{html}"
    );
}

#[test]
fn the_name_in_the_first_card_of_an_empty_conversation() {
    assert_inert("intro card", |name| {
        Run::at(renamed(
            chatting(ada(Trust::NotVerified), Conversation::new(key(1))),
            name,
        ))
        .html()
    });
}

#[test]
fn the_name_over_a_message_the_contact_wrote() {
    assert_inert("writer of a message", |name| {
        Run::at(renamed(talking(), name)).html()
    });
}

#[test]
fn the_name_in_the_line_of_a_message_not_delivered() {
    assert_inert("not delivered", |name| {
        Run::at(renamed(three_sends(), name)).html()
    });
}

#[test]
fn the_name_in_the_reason_a_message_was_not_delivered() {
    for why in [
        NotDeliveredWhy::ContactGone,
        NotDeliveredWhy::AccountSealed,
        NotDeliveredWhy::Unacknowledged,
    ] {
        let state = Delivery::NotDelivered(Some(why));
        assert_inert(&format!("{why:?}"), |name| {
            let shell = own_messages(ada(Trust::NotVerified), &[state]);
            Run::at(renamed(shell, name)).html()
        });
    }
}

#[test]
fn the_name_in_the_line_of_a_message_that_may_not_have_arrived() {
    for state in [
        Delivery::Partly(Rest::Waiting),
        Delivery::Partly(Rest::NoAnswer),
        Delivery::Partly(Rest::Lost),
        Delivery::NoAnswer,
    ] {
        assert_inert(&format!("{state:?}"), |name| {
            let shell = own_messages(ada(Trust::NotVerified), &[state]);
            Run::at(renamed(shell, name)).html()
        });
    }
}

#[test]
fn the_name_in_the_line_of_a_message_that_is_sending() {
    assert_inert("sending", |name| {
        let shell = pending(three_sends(), 0, "fourth", Some(SendFault::Unreachable));
        Run::at(renamed(shell, name)).html()
    });
}

#[test]
fn the_name_in_the_bar_of_a_conversation_the_keys_of_changed() {
    for trust in [Trust::KeysChangedVerified, Trust::KeysChangedNotVerified] {
        assert_inert(&format!("keys changed {trust:?}"), |name| {
            Run::at(renamed(chatting(ada(trust), read(Vec::new())), name)).html()
        });
    }
}

#[test]
fn the_name_in_the_notes_of_a_contact_held_by_username() {
    assert_inert("held contact", |name| {
        let mut shell = chatting(held_only(1, "Ada"), read(Vec::new()));
        shell = renamed(shell, name);
        Run::at(shell).html()
    });
    assert_inert("held contact, a text refused", |name| {
        let mut shell = chatting(held_only(1, "Ada"), read(Vec::new()));
        shell = renamed(shell, name);
        let phase = ComposerPhase::Refused(SendFault::TooLong);
        Run::at(composing(shell, phase)).html()
    });
}

/// The details of the contact of `trust` with `number` and `check`, named
/// `name`.
fn details(trust: Trust, number: Number, check: Check, name: &str) -> Shell {
    let row = crate::port::chat::ContactLine {
        trust,
        ..contact(1, name)
    };
    let mut shell = open_with(me("Sam", "sam"), vec![row], 0);
    shell.main = Main::Contact(Details {
        account: key(1),
        number,
        check,
        ..Details::of(key(1))
    });
    shell
}

#[test]
fn the_name_in_the_rows_of_the_details() {
    for trust in [
        Trust::NotVerified,
        Trust::Verified,
        Trust::KeysChangedVerified,
    ] {
        assert_inert(&format!("details {trust:?}"), |name| {
            Run::at(details(trust, Number::Hidden, Check::Idle, name)).html()
        });
    }
}

#[test]
fn the_name_in_the_form_that_compares_the_number() {
    assert_inert("compare form", |name| {
        let shown = Number::Shown(number());
        Run::at(details(Trust::NotVerified, shown, Check::Typing, name)).html()
    });
    assert_inert("compare done", |name| {
        let shown = Number::Shown(number());
        Run::at(details(Trust::Verified, shown, Check::Done, name)).html()
    });
}

#[test]
fn the_own_name_in_the_form_that_compares_the_number() {
    assert_inert("own name in the compare form", |name| {
        let shown = Number::Shown(number());
        let mut shell = details(Trust::NotVerified, shown, Check::Typing, "Bruno");
        shell.me = Some(me(name, "sam"));
        Run::at(shell).html()
    });
}

#[test]
fn the_name_in_the_notes_of_a_refused_comparison() {
    for fault in [
        NumberFault::Mismatch,
        NumberFault::NotAContact,
        NumberFault::NotChanged,
    ] {
        assert_inert(&format!("refused {fault:?}"), |name| {
            let shown = Number::Shown(number());
            let check = Check::Refused(fault);
            Run::at(details(Trust::NotVerified, shown, check, name)).html()
        });
    }
}

#[test]
fn the_name_in_the_confirmation_of_a_deletion() {
    for removal in [
        Removal::Asking {
            with: key(1),
            fault: None,
        },
        Removal::Deleting {
            with: key(1),
            op: Op::new(0),
        },
    ] {
        assert_inert(&format!("deletion {removal:?}"), |name| {
            let mut shell = details(Trust::NotVerified, Number::Hidden, Check::Idle, name);
            shell.removal = Some(removal.clone());
            Run::at(shell).html()
        });
    }
}

/// A result named `name`.
fn named(name: &str) -> Found {
    Found {
        username: ContactName::chosen(name.to_owned()),
        ..found(5, "x")
    }
}

#[test]
fn the_name_searched_and_the_names_found_with_the_note_about_them() {
    assert_inert("results", |name| {
        let phase = AddPhase::Results {
            typed: typed(name),
            found: vec![named(name), named(name)],
        };
        Run::at(flow(Way::Username, phase)).html()
    });
}

#[test]
fn the_name_of_the_result_chosen_and_the_label_of_the_button_that_adds_it() {
    assert_inert("chosen result", |name| {
        let phase = AddPhase::Chosen {
            typed: typed("ana"),
            found: vec![named(name)],
            chosen: named(name),
            step: AddStep::Preview,
        };
        Run::at(flow(Way::Username, phase)).html()
    });
}

#[test]
fn the_name_of_the_contact_just_added_and_the_label_of_the_button_that_compares() {
    for check in [Check::Idle, Check::Typing, Check::Done] {
        assert_inert(&format!("added {check:?}"), |name| {
            let mut just = added(5, "x");
            just.contact.name = ContactName::chosen(name.to_owned());
            just.contact.trust = Trust::NotVerified;
            just.username = Some(ContactName::chosen(name.to_owned()));
            Run::at(flow(Way::Card, AddPhase::Added { added: just, check })).html()
        });
    }
}
