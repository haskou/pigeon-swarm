// SPDX-License-Identifier: AGPL-3.0-only
//! Planted payloads in every text slot of the shell: each comes out as text,
//! isolated.

use super::{Run, changed, open, open_with};
use crate::model::shell::{
    AddFlow, AddPhase, AddStep, Check, Details, LocalLine, Main, Number, Op, Removal, Subject, Way,
};
use crate::port::chat::{
    ContactLine, ContactName, DeleteFault, Found, MessageText, NumberFault, SearchText, Trust,
};
use crate::port::doubles::chat::{added, contact, found, key, me, number};
use crate::test_probes::{DIRECTION_CONTROLS, assert_name_shows_text, assert_slot_shows_text};

#[test]
fn the_own_name_shows_a_payload_as_text() {
    assert_name_shows_text(|text| Run::at(open_with(me(text, "sam"), Vec::new(), 0)).html());
}

#[test]
fn the_own_username_shows_a_payload_as_text() {
    assert_name_shows_text(|text| {
        let mut who = me("x", text);
        who.name = None;
        Run::at(open_with(who, Vec::new(), 0)).html()
    });
}

#[test]
fn the_name_of_a_chat_row_shows_a_payload_as_text() {
    assert_name_shows_text(|text| {
        let row = ContactLine {
            name: ContactName::chosen(text.to_owned()),
            ..contact(1, "x")
        };
        Run::at(open_with(me("Sam", "sam"), vec![row], 0)).html()
    });
}

#[test]
fn an_unnamed_message_shows_a_payload_as_text() {
    assert_slot_shows_text(|text| {
        let mut shell = open();
        shell.unnamed = vec![LocalLine {
            number: 0,
            text: MessageText::new(text.to_owned()),
        }];
        Run::at(shell).html()
    });
}

#[test]
fn every_name_sits_in_an_isolate() {
    let html = Run::at(open_with(me("Sam", "sam"), vec![contact(1, "Ada")], 0)).html();
    assert!(html.contains("<bdi>Sam</bdi>"), "{html}");
    assert!(html.contains("<bdi>Ada</bdi>"), "{html}");
}

/// The open shell with the add flow at `phase`.
fn in_flow(phase: AddPhase) -> crate::model::shell::Shell {
    changed(open(), |shell| {
        shell.add = Some(AddFlow {
            way: Way::Username,
            phase,
            compared: false,
        });
    })
}

/// A result named `name`.
fn named(name: &str) -> Found {
    Found {
        username: ContactName::chosen(name.to_owned()),
        ..found(5, "x")
    }
}

#[test]
fn the_text_searched_is_drawn_nowhere() {
    let typed = || SearchText::new("zorro".to_owned());
    for phase in [
        AddPhase::Results {
            typed: typed(),
            found: vec![found(5, "ana")],
        },
        AddPhase::NotFound(typed()),
    ] {
        let html = Run::at(in_flow(phase)).html();
        assert!(!html.contains("zorro"), "{html}");
    }
}

#[test]
fn the_username_of_a_result_shows_a_payload_as_text() {
    assert_name_shows_text(|text| {
        let phase = AddPhase::Results {
            typed: SearchText::new("ana".to_owned()),
            found: vec![named(text)],
        };
        Run::at(in_flow(phase)).html()
    });
}

#[test]
fn the_username_of_a_chosen_result_shows_a_payload_as_text() {
    assert_name_shows_text(|text| {
        let phase = AddPhase::Chosen {
            typed: SearchText::new("ana".to_owned()),
            found: vec![named(text)],
            chosen: named(text),
            step: AddStep::Preview,
        };
        Run::at(in_flow(phase)).html()
    });
}

#[test]
fn the_name_of_a_contact_just_added_shows_a_payload_as_text() {
    for check in [
        Check::Idle,
        Check::Typing,
        Check::Done,
        Check::Refused(NumberFault::Mismatch),
    ] {
        assert_name_shows_text(|text| {
            let mut just = added(5, "x");
            just.contact.name = ContactName::chosen(text.to_owned());
            just.contact.trust = Trust::Verified;
            just.username = Some(ContactName::chosen(text.to_owned()));
            Run::at(in_flow(AddPhase::Added { added: just, check })).html()
        });
    }
}

#[test]
fn the_name_in_the_details_shows_a_payload_as_text() {
    for (trust, check) in [
        (Trust::NotVerified, Check::Idle),
        (Trust::KeysChangedVerified, Check::Idle),
        (Trust::Verified, Check::Done),
        (Trust::NotVerified, Check::Refused(NumberFault::Mismatch)),
    ] {
        assert_name_shows_text(|text| {
            let row = ContactLine {
                name: ContactName::chosen(text.to_owned()),
                trust,
                ..contact(1, "x")
            };
            let mut shell = open_with(me("Sam", "sam"), vec![row], 0);
            *shell.main_mut() = Main::Contact(Details {
                account: key(1),
                number: Number::Shown(number()),
                check,
                ..Details::of(key(1))
            });
            Run::at(shell).html()
        });
    }
}

#[test]
fn the_name_in_the_confirmation_of_a_deletion_shows_a_payload_as_text() {
    let states: [fn(Subject) -> Removal; 3] = [
        |with| Removal::Asking { with, fault: None },
        |with| Removal::Asking {
            with,
            fault: Some(DeleteFault::Store),
        },
        |with| Removal::Deleting {
            with,
            op: Op::new(0),
        },
    ];
    for removal in states {
        assert_name_shows_text(|text| {
            let row = ContactLine {
                name: ContactName::chosen(text.to_owned()),
                ..contact(1, "x")
            };
            let asked = removal(Subject::of(&row));
            let mut shell = open_with(me("Sam", "sam"), vec![row], 0);
            *shell.main_mut() = Main::Contact(Details::of(key(1)));
            shell.removal = Some(asked);
            Run::at(shell).html()
        });
    }
}

#[test]
fn a_direction_control_in_a_name_never_reaches_the_lists_and_the_add_dialog() {
    let plain_phase = || AddPhase::Chosen {
        typed: SearchText::new("ana".to_owned()),
        found: vec![named("ana")],
        chosen: named("ana"),
        step: AddStep::Preview,
    };
    let plain_add = Run::at(in_flow(plain_phase())).html();
    let plain_list = Run::at(open_with(me("Sam", "sam"), vec![contact(1, "Ada")], 0)).html();
    for control in DIRECTION_CONTROLS {
        let name = format!("{control}ana{control}");
        let phase = AddPhase::Chosen {
            typed: SearchText::new("ana".to_owned()),
            found: vec![named(&name)],
            chosen: named(&name),
            step: AddStep::Preview,
        };
        let html = Run::at(in_flow(phase)).html();
        assert!(
            html.contains("<h3 class=\"who-name\"><bdi>ana</bdi></h3>"),
            "{control:?}: {html}"
        );
        assert_eq!(
            html.matches(control).count(),
            plain_add.matches(control).count(),
            "add dialog {control:?}: {html}"
        );
        let own = format!("{control}Sam{control}");
        let listed = format!("{control}Ada{control}");
        let html = Run::at(open_with(me(&own, "sam"), vec![contact(1, &listed)], 0)).html();
        assert!(
            html.contains("<bdi>Sam</bdi>") && html.contains("<bdi>Ada</bdi>"),
            "{control:?}: {html}"
        );
        assert_eq!(
            html.matches(control).count(),
            plain_list.matches(control).count(),
            "lists {control:?}: {html}"
        );
    }
}
