// SPDX-License-Identifier: AGPL-3.0-only
//! A name another person chose, with the marks that close an isolate and the
//! mark that overrides the direction, in every place of the shell that shows
//! one: the page is the page of the plain name, so no mark of the name reaches
//! the text around it, in an element or in an attribute.

use super::add::{flow, typed};
use super::conversation::{
    ada, chatting, composing, own_messages, pending, read, talking, three_sends,
};
use super::variants::{DELIVERY_STATES, NOT_DELIVERED_REASONS, NUMBER_FAULTS, TRUSTS};
use super::{Run, open_with};
use crate::model::shell::{
    AddPhase, AddStep, Check, ComposerPhase, Conversation, Details, Main, Number, Op, Removal,
    Shell, Subject, Way,
};
use crate::port::chat::{ContactName, Delivery, Found, SendFault, StoreFault, Trust};
use crate::port::doubles::chat::{added, by_username, contact, found, key, me, number};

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
fn the_name_in_the_head_of_a_conversation() {
    assert_inert("conversation head", |name| {
        Run::at(renamed(
            chatting(ada(Trust::NotVerified), read(Vec::new())),
            name,
        ))
        .html()
    });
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
fn the_name_over_the_form_that_compares_the_number() {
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
fn the_name_in_the_confirmation_of_a_deletion() {
    type Open = fn(Subject) -> Removal;
    let states: [(&str, Open); 2] = [
        ("asking", |with| Removal::Asking { with, fault: None }),
        ("running", |with| Removal::Deleting {
            with,
            op: Op::new(0),
        }),
    ];
    for (state, removal) in states {
        assert_inert(state, |name| {
            let mut shell = details(Trust::NotVerified, Number::Hidden, Check::Idle, name);
            shell.removal = Some(removal(Subject::of(&contact(1, name))));
            Run::at(shell).html()
        });
    }
}

/// A name that is in no text of ours.
const NAME: &str = "Zorro";

/// The places of `html` where [`NAME`] is not the whole text of an element of
/// its own, but a part of a sentence or of an attribute: what stands there.
fn in_a_sentence(html: &str) -> Vec<&str> {
    html.match_indices(NAME)
        .map(|(place, _)| html.split_at(place))
        .filter(|(before, after)| {
            let alone = before
                .strip_suffix("<bdi>")
                .is_some_and(|before| before.ends_with('>'))
                && after[NAME.len()..].starts_with("</bdi></");
            !alone
        })
        .map(|(_, after)| after.lines().next().unwrap_or_default())
        .collect()
}

#[test]
fn no_sentence_about_a_contact_holds_its_name() {
    let mut states = vec![
        (
            "a message that is sending".to_owned(),
            pending(three_sends(), 0, "fourth", Some(SendFault::Unreachable)),
        ),
        (
            "a contact added by username".to_owned(),
            chatting(by_username(1, NAME), read(Vec::new())),
        ),
        (
            "a contact added by username, a text refused".to_owned(),
            composing(
                chatting(by_username(1, NAME), read(Vec::new())),
                ComposerPhase::NotStored(StoreFault::Refused(SendFault::TooLong)),
            ),
        ),
    ];
    let reasons = NOT_DELIVERED_REASONS
        .iter()
        .map(|why| Delivery::NotDelivered(Some(*why)));
    for state in DELIVERY_STATES.iter().copied().chain(reasons) {
        states.push((
            format!("{state:?}"),
            own_messages(ada(Trust::NotVerified), &[state]),
        ));
    }
    for trust in TRUSTS {
        states.push((
            format!("an empty chat, {trust:?}"),
            chatting(ada(*trust), read(Vec::new())),
        ));
        states.push((
            format!("the details, {trust:?}"),
            details(*trust, Number::Hidden, Check::Idle, NAME),
        ));
    }
    let refusals = NUMBER_FAULTS.iter().map(|fault| Check::Refused(*fault));
    for check in [Check::Idle, Check::Typing, Check::Done]
        .into_iter()
        .chain(refusals)
    {
        let shown = Number::Shown(number());
        states.push((
            format!("the comparison of a contact, {check:?}"),
            details(Trust::Verified, shown, check, NAME),
        ));
        let mut just = added(5, NAME);
        just.contact.trust = Trust::Verified;
        states.push((
            format!("the contact just added, {check:?}"),
            flow(Way::Card, AddPhase::Added { added: just, check }),
        ));
    }
    for fault in NUMBER_FAULTS {
        states.push((
            format!("a number that failed, {fault:?}"),
            details(
                Trust::NotVerified,
                Number::Failed(*fault),
                Check::Typing,
                NAME,
            ),
        ));
    }
    for (state, mut shell) in states {
        // The contact just added is in no list yet.
        if let Some(row) = shell.contacts.rows.first_mut() {
            row.name = ContactName::chosen(NAME.to_owned());
        }
        let html = Run::at(shell).html();
        assert!(html.contains(NAME), "{state}: {html}");
        assert_eq!(in_a_sentence(&html), Vec::<&str>::new(), "{state}");
    }
    // The control: a name in a sentence, at its start, and in an attribute.
    for planted in [
        "<p>Talk to <bdi>Zorro</bdi> outside.</p>",
        "<p><bdi>Zorro</bdi> may not have it.</p>",
        "<input placeholder=\"Message Zorro\">",
    ] {
        assert_eq!(in_a_sentence(planted).len(), 1, "{planted}");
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
fn the_name_of_the_result_chosen() {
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
fn the_name_of_the_contact_just_added() {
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
