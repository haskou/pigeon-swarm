// SPDX-License-Identifier: AGPL-3.0-only
//! The dialog: see-through or opaque, with the backdrop and the close button
//! as submit buttons of the safe action.

use dioxus::prelude::*;

use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::{Backdrop, Dialog};
use crate::test_probes::{Page, msg, render};

fn dialog(backdrop: Backdrop) -> String {
    render(move || {
        rsx! {
            Dialog {
                title: msg("Stop setting up your account?"),
                backdrop,
                dismiss: "cancel-keep-going",
                actions: rsx! {
                    ActionButton { form: "cancel-stop", kind: ButtonKind::Neutral, label: msg("Stop setup") }
                    ActionButton {
                        form: "cancel-keep-going",
                        kind: ButtonKind::Primary,
                        label: msg("Keep going"),
                        autofocus: true,
                    }
                },
                p { "The seed on this screen will be discarded." }
            }
        }
    })
}

#[test]
fn a_see_through_dialog_has_the_plain_layer() {
    let html = dialog(Backdrop::SeeThrough);
    assert!(html.starts_with("<div class=\"dialog-layer\">"), "{html}");
}

#[test]
fn an_opaque_dialog_has_the_opaque_layer() {
    let html = dialog(Backdrop::Opaque);
    assert!(
        html.starts_with("<div class=\"dialog-layer opaque\">"),
        "{html}"
    );
}

#[test]
fn the_backdrop_submits_the_form_of_the_safe_action() {
    for backdrop in [Backdrop::SeeThrough, Backdrop::Opaque] {
        let html = dialog(backdrop);
        assert!(
            html.contains(
                "<button class=\"dialog-backdrop\" type=\"submit\" form=\"cancel-keep-going\" tabindex=\"-1\" aria-hidden=\"true\"></button>"
            ),
            "{html}"
        );
    }
}

#[test]
fn the_close_button_submits_the_form_of_the_safe_action_and_has_a_name() {
    let html = dialog(Backdrop::Opaque);
    assert!(
        html.contains(
            "<button class=\"icon-button\" type=\"submit\" form=\"cancel-keep-going\" aria-label=\"Close\">"
        ),
        "{html}"
    );
}

#[test]
fn the_dialog_is_named_by_its_title() {
    let html = dialog(Backdrop::Opaque);
    assert!(
        html.contains(
            "<section class=\"dialog\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"dialog-title\">"
        ),
        "{html}"
    );
    assert!(
        html.contains(
            "<h2 class=\"dialog-title\" id=\"dialog-title\">Stop setting up your account?</h2>"
        ),
        "{html}"
    );
}

#[test]
fn the_body_and_the_actions_are_drawn_in_their_parts() {
    let html = dialog(Backdrop::Opaque);
    assert!(
        html.contains(
            "<div class=\"dialog-body\"><p>The seed on this screen will be discarded.</p></div>"
        ),
        "{html}"
    );
    let foot = html
        .split("<footer class=\"dialog-foot\">")
        .nth(1)
        .expect("the foot of the dialog");
    let stop = foot.find("Stop setup").expect("the first action");
    let keep = foot.find("Keep going").expect("the second action");
    assert!(
        stop < keep,
        "the actions keep the order they were given in: {foot}"
    );
}

#[test]
fn only_the_action_the_screen_chose_asks_for_the_focus() {
    let html = dialog(Backdrop::Opaque);
    assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
    assert!(
        html.contains("form=\"cancel-keep-going\" autofocus=true"),
        "{html}"
    );
}

#[test]
fn a_dialog_confirms_nothing_by_itself() {
    // No listener of its own: only the forms of the screen hear a submit.
    let page = Page::open(|| {
        rsx! {
            Dialog {
                title: msg("Use password only?"),
                backdrop: Backdrop::SeeThrough,
                dismiss: "lower-cancel",
                actions: rsx! { "actions" },
                p { "body" }
            }
        }
    });
    assert!(
        page.listener_kinds().is_empty(),
        "{:?}",
        page.listener_kinds()
    );
}
