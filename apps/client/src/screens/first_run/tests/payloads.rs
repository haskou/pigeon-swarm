// SPDX-License-Identifier: AGPL-3.0-only
//! The planted payloads, for every slot of the flow that shows text the client
//! did not write: what a person typed and gets back after a refused submit,
//! and what the backend gave. Each payload must come out as text.

use super::{NODE, NUMBER, Run, entry, names, node_fault, node_reached, node_step, opened};
use crate::model::first_run::{Ready, ReadyFor, ReadyPhase, Session, Stage};
use crate::port::chat::Findable;
use crate::port::doubles::{Script, account_number, node_address};
use crate::port::first_run::{NamesFault, NodeRefusal, PublishFault, Tier};
use crate::port::username::{NodeFault, UsernameFault};
use crate::screens::first_run::handlers::Control;
use crate::test_probes::{PAYLOADS, assert_name_shows_text, assert_slot_shows_text, escaped};

/// The markup of the flow at `stage` with `session`.
fn draw(stage: Stage, session: Session) -> String {
    Run::at(stage, session).html()
}

#[test]
fn a_refused_node_address_is_shown_as_text() {
    assert_slot_shows_text(|text| {
        draw(
            node_step(text, Some(NodeRefusal::Malformed)),
            Session::new(),
        )
    });
}

#[test]
fn the_name_and_port_of_a_node_that_answered_are_shown_as_text() {
    assert_name_shows_text(|text| draw(node_reached(text), Session::new()));
}

#[test]
fn the_node_address_of_a_failed_publication_is_shown_as_text() {
    assert_slot_shows_text(|text| {
        draw(
            node_fault(PublishFault::Refused, text, None),
            opened(Tier::SystemLogin),
        )
    });
}

#[test]
fn a_display_name_that_comes_back_is_shown_as_text() {
    assert_slot_shows_text(|text| {
        draw(
            names(
                Some(NamesFault::DisplayNameRefused),
                Some(entry(text, "ada", Findable::NotPublished)),
            ),
            opened(Tier::SystemLogin),
        )
    });
}

#[test]
fn a_username_that_comes_back_is_shown_as_text() {
    assert_slot_shows_text(|text| {
        draw(
            names(
                Some(NamesFault::Username(UsernameFault::Character)),
                Some(entry("Ada", text, Findable::ByName)),
            ),
            opened(Tier::SystemLogin),
        )
    });
}

#[test]
fn a_username_in_the_notice_of_its_refusal_is_shown_as_text() {
    let refused = NamesFault::Username(UsernameFault::Node(NodeFault::NameKept));
    assert_name_shows_text(|text| {
        draw(
            names(Some(refused), Some(entry("Ada", text, Findable::ByName))),
            opened(Tier::SystemLogin),
        )
    });
}

#[test]
fn the_node_of_the_last_screen_is_shown_as_text() {
    assert_name_shows_text(|text| {
        draw(
            Stage::Ready(Ready {
                node: node_address(text),
                tier: Tier::SystemLogin,
                account_number: account_number(NUMBER),
                username: None,
                account: ReadyFor::NewAccount,
                phase: ReadyPhase::Shown,
            }),
            opened(Tier::SystemLogin),
        )
    });
}

#[test]
fn the_account_number_is_shown_as_text() {
    // Only a backend makes an account number; the screen still treats it as
    // text it did not write, in its visible form and in its spoken one.
    assert_slot_shows_text(|text| {
        draw(
            Stage::Ready(Ready {
                node: node_address(NODE),
                tier: Tier::SystemLogin,
                account_number: account_number(text),
                username: None,
                account: ReadyFor::NewAccount,
                phase: ReadyPhase::Shown,
            }),
            opened(Tier::SystemLogin),
        )
    });
}

#[test]
fn a_payload_typed_in_the_node_field_comes_back_as_text() {
    // The whole way: a real submit carries the payload, the backend refuses
    // it, and the screen shows it again in the field.
    for payload in PAYLOADS {
        let mut script = Script::all_good();
        script.node = Some(NodeRefusal::Malformed);
        let mut run = Run::with(node_step("", None), Session::new(), script);
        assert!(run.submit(Control::NodeConnect, &[("node-address", payload)]));
        let html = run.html();
        assert!(
            html.contains(&format!("initial_value=\"{}\"", escaped(payload))),
            "{payload:?} in {html}"
        );
        assert!(!html.contains("<script"), "{html}");
        assert!(!html.contains("planted.example\">"), "{html}");
    }
}

#[test]
fn a_payload_typed_in_the_names_form_comes_back_as_text() {
    for payload in PAYLOADS {
        let mut script = Script::all_good();
        script.display_name = Err(NamesFault::DisplayNameRefused);
        let mut run = Run::with(names(None, None), opened(Tier::SystemLogin), script);
        assert!(run.submit(
            Control::NamesDone,
            &[
                ("display-name", payload),
                ("username", payload),
                ("findable", "not-published")
            ]
        ));
        let html = run.html();
        assert_eq!(
            html.matches(&format!("initial_value=\"{}\"", escaped(payload)))
                .count(),
            2,
            "{payload:?} in {html}"
        );
        assert!(!html.contains("<script"), "{html}");
        // As a choice it is refused: nothing more is published.
        let before = run.backend.calls();
        assert!(run.submit(
            Control::NamesDone,
            &[
                ("display-name", "Ada"),
                ("username", "ada"),
                ("findable", payload)
            ]
        ));
        assert_eq!(run.backend.calls(), before);
    }
}
