// SPDX-License-Identifier: AGPL-3.0-only
//! The action form and its button: a submit that carries nothing and is
//! always stopped.

use std::cell::Cell;
use std::rc::Rc;

use dioxus::html::SerializedFormData;
use dioxus::prelude::*;

use crate::components::action::{ActionButton, ActionForm};
use crate::components::button::ButtonKind;
use crate::test_probes::{Page, msg, render};

fn empty_submit() -> SerializedFormData {
    SerializedFormData::new(String::new(), Vec::new())
}

#[test]
fn an_action_form_is_an_empty_form_with_its_id() {
    let html = render(|| rsx! { ActionForm { id: "node-back", onsubmit: |_| {} } });
    assert_eq!(html, "<form id=\"node-back\" class=\"action-form\"></form>");
}

#[test]
fn an_action_form_has_no_target() {
    let html = render(|| rsx! { ActionForm { id: "node-back", onsubmit: |_| {} } });
    assert!(!html.contains("action="), "{html}");
    assert!(!html.contains("method="), "{html}");
}

#[test]
fn an_action_form_may_hold_its_button() {
    let html = render(|| {
        rsx! {
            ActionForm { id: "welcome-create", onsubmit: |_| {},
                ActionButton { form: "welcome-create", kind: ButtonKind::Primary, label: msg("Create") }
            }
        }
    });
    assert_eq!(
        html,
        "<form id=\"welcome-create\" class=\"action-form\">\
         <button type=\"submit\" class=\"button primary\" form=\"welcome-create\">Create</button>\
         </form>"
    );
}

#[test]
fn an_action_button_is_tied_to_its_form_by_the_form_attribute() {
    let html = render(|| {
        rsx! { ActionButton { form: "protect-back", kind: ButtonKind::Ghost, label: msg("Back") } }
    });
    assert_eq!(
        html,
        "<button type=\"submit\" class=\"button ghost\" form=\"protect-back\">Back</button>"
    );
}

#[test]
fn an_action_button_passes_every_state_to_the_button() {
    let html = render(|| {
        rsx! {
            ActionButton {
                form: "seed-continue",
                kind: ButtonKind::Primary,
                label: msg("Checking"),
                busy: true,
                wide: true,
                marker: "some-marker",
            }
        }
    });
    for part in [
        "class=\"button primary wide\"",
        "form=\"seed-continue\"",
        "disabled=true",
        "aria-disabled=\"true\"",
        "aria-describedby=\"some-marker\"",
        ">Checking</button>",
    ] {
        assert!(html.contains(part), "{part} missing in {html}");
    }
    // A button that is off does not ask for the focus.
    let html = render(|| {
        rsx! {
            ActionButton {
                form: "seed-continue",
                kind: ButtonKind::Primary,
                label: msg("Continue"),
                autofocus: true,
            }
        }
    });
    assert!(html.contains("autofocus=true"), "{html}");
}

#[test]
fn a_submit_calls_the_handler_once_and_is_stopped() {
    let calls = Rc::new(Cell::new(0_u32));
    let seen = Rc::clone(&calls);
    let mut page = Page::open(move || {
        let seen = Rc::clone(&seen);
        rsx! { ActionForm { id: "node-back", onsubmit: move |_| seen.set(seen.get() + 1) } }
    });
    let stopped = page.send("submit", 0, empty_submit());
    assert_eq!(calls.get(), 1);
    assert!(
        stopped,
        "the form must stop the submit so the page does not navigate"
    );
}

#[test]
fn a_submit_is_stopped_even_when_the_handler_does_nothing() {
    let mut page = Page::open(|| rsx! { ActionForm { id: "node-back", onsubmit: |_| {} } });
    assert!(page.send("submit", 0, empty_submit()));
}

#[test]
fn an_action_form_listens_for_submit_only() {
    let page = Page::open(|| rsx! { ActionForm { id: "node-back", onsubmit: |_| {} } });
    assert_eq!(
        page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ["submit"]
    );
}
