// SPDX-License-Identifier: AGPL-3.0-only
//! The button: five kinds, busy, wide, focused first, tied to a form, marked.

use dioxus::prelude::*;

use crate::components::action::ActionForm;
use crate::components::button::{Button, ButtonKind};
use crate::test_probes::{Page, msg, render};

#[test]
fn a_primary_button_is_a_submit_button_with_its_label() {
    let html = render(|| rsx! { Button { kind: ButtonKind::Primary, label: msg("Continue") } });
    assert_eq!(
        html,
        "<button type=\"submit\" class=\"button primary\">Continue</button>"
    );
}

#[test]
fn each_kind_has_its_class() {
    let kinds = [
        (ButtonKind::Primary, "button primary"),
        (ButtonKind::Neutral, "button neutral"),
        (ButtonKind::Ghost, "button ghost"),
        (ButtonKind::Danger, "button danger"),
        (ButtonKind::Link, "button link"),
    ];
    for (kind, class) in kinds {
        let html = render(move || rsx! { Button { kind, label: msg("Back") } });
        assert!(html.contains(&format!("class=\"{class}\"")), "{html}");
        assert!(html.contains("type=\"submit\""), "{html}");
    }
}

#[test]
fn the_list_of_kinds_holds_every_kind_once() {
    let classes: std::collections::BTreeSet<_> =
        ButtonKind::ALL.iter().map(|kind| kind.class()).collect();
    assert_eq!(classes.len(), 5);
}

#[test]
fn a_busy_button_is_disabled_and_keeps_its_label() {
    let html = render(|| {
        rsx! { Button { kind: ButtonKind::Primary, label: msg("Checking the node"), busy: true } }
    });
    assert!(html.contains("disabled=true"), "{html}");
    assert!(html.contains(">Checking the node</button>"), "{html}");
}

#[test]
fn a_button_asks_for_the_focus_only_once_it_can_take_it() {
    let mut page = Page::open(|| {
        let mut busy = use_signal(|| true);
        rsx! {
            ActionForm { id: "answer", onsubmit: move |_| busy.set(false) }
            Button { kind: ButtonKind::Primary, label: msg("Save"), busy: busy(), autofocus: true }
        }
    });
    let html = page.html();
    assert!(html.contains("disabled=true"), "{html}");
    assert!(!html.contains("autofocus"), "{html}");
    page.submit("answer", &[]);
    let html = page.html();
    assert!(!html.contains("disabled"), "{html}");
    assert!(html.contains("autofocus=true>Save</button>"), "{html}");
}

#[test]
fn a_button_that_is_not_busy_has_no_disabled_attribute() {
    for kind in ButtonKind::ALL {
        let html = render(move || rsx! { Button { kind, label: msg("Connect") } });
        assert!(!html.contains("disabled"), "{html}");
    }
}

#[test]
fn a_wide_button_has_the_wide_class() {
    let html =
        render(|| rsx! { Button { kind: ButtonKind::Neutral, label: msg("Create"), wide: true } });
    assert!(html.contains("class=\"button neutral wide\""), "{html}");
}

#[test]
fn a_button_outside_its_form_names_the_form() {
    let html = render(|| {
        rsx! { Button { kind: ButtonKind::Ghost, label: msg("Back"), form: "node-back" } }
    });
    assert!(html.contains("form=\"node-back\""), "{html}");
}

#[test]
fn a_button_inside_its_form_names_no_form() {
    let html = render(|| rsx! { Button { kind: ButtonKind::Primary, label: msg("Connect") } });
    assert!(!html.contains("form="), "{html}");
}

#[test]
fn the_focused_first_button_asks_for_the_focus() {
    let html = render(|| {
        rsx! { Button { kind: ButtonKind::Primary, label: msg("Keep going"), autofocus: true } }
    });
    assert!(html.contains("autofocus=true"), "{html}");
}

#[test]
fn a_button_does_not_ask_for_the_focus_by_itself() {
    let html = render(|| rsx! { Button { kind: ButtonKind::Primary, label: msg("Keep going") } });
    assert!(!html.contains("autofocus"), "{html}");
}

#[test]
fn a_button_beside_a_marker_is_unavailable_and_described_by_it() {
    let html = render(|| {
        rsx! { Button { kind: ButtonKind::Primary, label: msg("Open Pigeon Swarm"), marker: "open-marker" } }
    });
    assert!(html.contains("aria-disabled=\"true\""), "{html}");
    assert!(html.contains("aria-describedby=\"open-marker\""), "{html}");
}

#[test]
fn a_button_without_a_marker_is_not_announced_as_unavailable() {
    let html = render(|| rsx! { Button { kind: ButtonKind::Primary, label: msg("Done") } });
    assert!(!html.contains("aria-disabled"), "{html}");
    assert!(!html.contains("aria-describedby"), "{html}");
}

#[test]
fn a_button_listens_for_nothing() {
    let page = Page::open(|| rsx! { Button { kind: ButtonKind::Primary, label: msg("Done") } });
    assert!(
        page.listener_kinds().is_empty(),
        "{:?}",
        page.listener_kinds()
    );
}

#[test]
fn a_button_says_its_spoken_name_only_when_it_has_one() {
    let html = render(|| {
        rsx! {
            Button { kind: ButtonKind::Neutral, label: msg("Copy"), spoken: msg("Copy node ID") }
        }
    });
    assert!(html.contains("aria-label=\"Copy node ID\""), "{html}");
    assert!(html.contains(">Copy</button>"), "{html}");
    let html = render(|| rsx! { Button { kind: ButtonKind::Neutral, label: msg("Copy") } });
    assert!(!html.contains("aria-label"), "{html}");
}
