// SPDX-License-Identifier: AGPL-3.0-only
//! The text field: ready, with an error, disabled; with and without help,
//! placeholder and starting text; on one line and on several.

use dioxus::prelude::*;

use crate::components::field::{Field, FieldState};
use crate::test_probes::{Page, assert_slot_shows_text, msg, render, user};
use crate::text::UserText;

#[test]
fn an_empty_field_has_a_label_tied_to_its_input() {
    let html = render(|| rsx! { Field { name: "node", label: msg("Node address") } });
    assert_eq!(
        html,
        "<div class=\"field\">\
         <label class=\"field-label\" for=\"field-node\">Node address</label>\
         <div class=\"field-box\">\
         <input id=\"field-node\" class=\"field-input\" type=\"text\" name=\"node\"/>\
         </div></div>"
    );
}

#[test]
fn the_placeholder_is_shown_while_the_field_is_empty() {
    let html = render(|| {
        rsx! { Field { name: "node", label: msg("Node address"), placeholder: msg("Paste the address you were given") } }
    });
    assert!(
        html.contains("placeholder=\"Paste the address you were given\""),
        "{html}"
    );
}

#[test]
fn the_help_line_describes_the_input() {
    let html = render(|| {
        rsx! { Field { name: "node", label: msg("Node address"), help: msg("The owner of the node can give you the address.") } }
    });
    assert!(html.contains("aria-describedby=\"help-node\""), "{html}");
    assert!(
        html.contains(
            "<p class=\"field-help\" id=\"help-node\">The owner of the node can give you the address.</p>"
        ),
        "{html}"
    );
}

#[test]
fn a_field_without_help_names_no_description() {
    let html = render(|| rsx! { Field { name: "node", label: msg("Node address") } });
    assert!(!html.contains("aria-describedby"), "{html}");
    assert!(!html.contains("field-help"), "{html}");
}

#[test]
fn a_filled_field_starts_with_its_text_as_the_default_value() {
    let html = render(|| {
        rsx! { Field { name: "display-name", label: msg("Display name"), value: user("Sam Rivera") } }
    });
    assert!(html.contains("initial_value=\"Sam Rivera\""), "{html}");
}

#[test]
fn a_field_with_an_error_has_the_error_class() {
    let html = render(|| {
        rsx! { Field { name: "node", label: msg("Node address"), help: msg("This is not a node address."), state: FieldState::Error } }
    });
    assert!(html.starts_with("<div class=\"field error\">"), "{html}");
    assert!(!html.contains("disabled"), "{html}");
}

#[test]
fn a_disabled_field_takes_no_text() {
    let html = render(|| {
        rsx! { Field { name: "node", label: msg("Node address"), state: FieldState::Disabled } }
    });
    assert!(html.starts_with("<div class=\"field disabled\">"), "{html}");
    assert!(html.contains("disabled=true"), "{html}");
}

#[test]
fn a_required_field_says_so_to_the_webview() {
    let html =
        render(|| rsx! { Field { name: "node", label: msg("Node address"), required: true } });
    assert!(html.contains("required=true"), "{html}");
}

#[test]
fn a_field_is_not_required_by_itself() {
    let html = render(|| rsx! { Field { name: "node", label: msg("Node address") } });
    assert!(!html.contains("required"), "{html}");
}

#[test]
fn a_text_field_is_never_a_password_or_a_file_field() {
    for state in [FieldState::Ready, FieldState::Error, FieldState::Disabled] {
        let html =
            render(move || rsx! { Field { name: "node", label: msg("Node address"), state } });
        assert!(html.contains("type=\"text\""), "{html}");
        assert_eq!(html.matches("type=").count(), 1, "{html}");
    }
}

#[test]
fn a_field_listens_for_nothing() {
    let page = Page::open(|| rsx! { Field { name: "node", label: msg("Node address") } });
    assert!(
        page.listener_kinds().is_empty(),
        "{:?}",
        page.listener_kinds()
    );
}

/// A field of three lines that starts with `value`, in the state `state`.
fn three_lines(value: Option<UserText>, state: FieldState) -> Element {
    rsx! { Field { name: "bio", label: msg("About you"), help: msg("Everyone sees it."), value, state, lines: Some(3) } }
}

#[test]
fn a_field_of_several_lines_is_a_control_tied_to_its_label_and_its_help() {
    let html = render(|| three_lines(None, FieldState::Ready));
    assert_eq!(
        html,
        "<div class=\"field\">\
         <label class=\"field-label\" for=\"field-bio\">About you</label>\
         <div class=\"field-box multi\">\
         <textarea id=\"field-bio\" class=\"field-input multi field-text\" name=\"bio\" \
         rows=\"3\" aria-describedby=\"help-bio\"></textarea>\
         </div>\
         <p class=\"field-help\" id=\"help-bio\">Everyone sees it.</p></div>"
    );
}

#[test]
fn a_field_of_several_lines_starts_with_its_text_and_every_line_break() {
    let html = render(|| three_lines(Some(user("one\ntwo\n\nthree")), FieldState::Ready));
    assert!(html.contains(">one\ntwo\n\nthree</textarea>"), "{html}");
}

#[test]
fn a_field_of_several_lines_shows_a_payload_as_text() {
    assert_slot_shows_text(|text| {
        let text = text.to_owned();
        render(move || three_lines(Some(user(&text)), FieldState::Ready))
    });
}

#[test]
fn a_disabled_field_of_several_lines_takes_no_text() {
    let html = render(|| three_lines(Some(user("one")), FieldState::Disabled));
    assert!(html.starts_with("<div class=\"field disabled\">"), "{html}");
    let control = html.split("<textarea").nth(1).unwrap_or_default();
    assert!(control.contains("disabled=true"), "{html}");
    let ready = render(|| three_lines(Some(user("one")), FieldState::Ready));
    assert!(!ready.contains("disabled"), "{ready}");
}

#[test]
fn a_field_of_one_line_or_less_is_the_one_line_input() {
    for lines in [None, Some(0), Some(1)] {
        let html = render(move || rsx! { Field { name: "bio", label: msg("About you"), lines } });
        assert!(html.contains("<input "), "{lines:?}: {html}");
        assert!(!html.contains("<textarea"), "{lines:?}: {html}");
    }
}

#[test]
fn a_field_of_several_lines_listens_for_nothing() {
    let page = Page::open(|| three_lines(None, FieldState::Ready));
    assert!(
        page.listener_kinds().is_empty(),
        "{:?}",
        page.listener_kinds()
    );
}
