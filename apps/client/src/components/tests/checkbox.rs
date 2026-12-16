// SPDX-License-Identifier: AGPL-3.0-only
//! The checkbox: a native tick box, required or not.

use dioxus::prelude::*;

use crate::components::checkbox::{Checkbox, TICKED};
use crate::test_probes::{Page, msg, render};

#[test]
fn a_checkbox_is_a_label_around_a_native_tick_box() {
    let html = render(
        || rsx! { Checkbox { name: "written-down", label: msg("I have written down all 16 groups.") } },
    );
    assert!(
        html.starts_with(
            "<label class=\"checkbox\"><input class=\"checkbox-input\" type=\"checkbox\" name=\"written-down\" value=\"yes\"/>"
        ),
        "{html}"
    );
    assert!(
        html.ends_with(
            "<span class=\"checkbox-label\">I have written down all 16 groups.</span></label>"
        ),
        "{html}"
    );
}

#[test]
fn a_ticked_box_sends_the_ticked_value() {
    assert_eq!(TICKED, "yes");
}

#[test]
fn a_checkbox_starts_not_ticked() {
    let html = render(|| rsx! { Checkbox { name: "written-down", label: msg("I have.") } });
    assert!(!html.contains("checked"), "{html}");
}

#[test]
fn a_required_checkbox_says_so_to_the_webview() {
    let html = render(
        || rsx! { Checkbox { name: "written-down", label: msg("I have."), required: true } },
    );
    assert!(html.contains("required=true"), "{html}");
}

#[test]
fn a_checkbox_is_not_required_by_itself() {
    let html = render(|| rsx! { Checkbox { name: "written-down", label: msg("I have.") } });
    assert!(!html.contains("required"), "{html}");
}

#[test]
fn the_drawn_box_is_decoration() {
    let html = render(|| rsx! { Checkbox { name: "written-down", label: msg("I have.") } });
    assert!(
        html.contains(
            "<span class=\"checkbox-box\" aria-hidden=\"true\"><svg class=\"icon icon-14\""
        ),
        "{html}"
    );
}

#[test]
fn a_checkbox_listens_for_nothing() {
    let page = Page::open(|| rsx! { Checkbox { name: "written-down", label: msg("I have.") } });
    assert!(
        page.listener_kinds().is_empty(),
        "{:?}",
        page.listener_kinds()
    );
}
