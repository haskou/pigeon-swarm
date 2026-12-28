// SPDX-License-Identifier: AGPL-3.0-only
//! The gate card, its title, text, step line and footer.

use dioxus::prelude::*;

use crate::components::gate::{Align, Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::test_probes::{msg, render};

#[test]
fn the_narrow_card_is_the_460_card() {
    let html = render(|| rsx! { GateCard { width: GateWidth::Narrow, "inside" } });
    assert_eq!(html, "<section class=\"gate gate-460\">inside</section>");
}

#[test]
fn the_regular_card_is_the_560_card() {
    let html = render(|| rsx! { GateCard { width: GateWidth::Regular, "inside" } });
    assert_eq!(html, "<section class=\"gate\">inside</section>");
}

#[test]
fn the_wide_card_is_the_600_card() {
    let html = render(|| rsx! { GateCard { width: GateWidth::Wide, "inside" } });
    assert_eq!(html, "<section class=\"gate gate-600\">inside</section>");
}

#[test]
fn the_title_is_the_heading_of_the_screen() {
    let html = render(|| rsx! { GateTitle { text: msg("Choose a node") } });
    assert_eq!(html, "<h1 class=\"gate-title\">Choose a node</h1>");
}

#[test]
fn a_centred_title_has_the_centred_class() {
    let html = render(|| rsx! { GateTitle { text: msg("Welcome"), align: Align::Centre } });
    assert_eq!(html, "<h1 class=\"gate-title centered\">Welcome</h1>");
}

#[test]
fn a_title_that_takes_the_focus_is_read_with_what_describes_it() {
    let html = render(|| {
        rsx! { GateTitle { text: msg("Locking"), focus: true, described: "why" } }
    });
    assert_eq!(
        html,
        "<h1 class=\"gate-title\" tabindex=\"-1\" autofocus=true aria-describedby=\"why\">Locking</h1>"
    );
}

#[test]
fn the_text_is_a_paragraph() {
    let html = render(|| rsx! { GateText { text: msg("A node stores your messages.") } });
    assert_eq!(
        html,
        "<p class=\"gate-text\">A node stores your messages.</p>"
    );
}

#[test]
fn a_centred_text_has_the_centred_class() {
    let html = render(|| rsx! { GateText { text: msg("Private."), align: Align::Centre } });
    assert_eq!(html, "<p class=\"gate-text centered\">Private.</p>");
}

#[test]
fn the_step_line_shows_its_text() {
    let html = render(|| rsx! { StepLine { text: msg("Step 2 of 5") } });
    assert_eq!(html, "<p class=\"step-line\">Step 2 of 5</p>");
}

#[test]
fn the_footer_puts_the_gap_between_its_two_sides() {
    let html = render(|| {
        rsx! {
            Footer { start: rsx! { "left" }, end: rsx! { "right" } }
        }
    });
    assert_eq!(
        html,
        "<div class=\"actions\">left<span class=\"actions-spacer\"></span>right</div>"
    );
}

#[test]
fn a_footer_with_one_side_keeps_it_at_the_end() {
    let html = render(|| rsx! { Footer { end: rsx! { "right" } } });
    assert_eq!(
        html,
        "<div class=\"actions\"><span class=\"actions-spacer\"></span>right</div>"
    );
}

#[test]
fn a_footer_with_only_a_start_keeps_it_at_the_start() {
    let html = render(|| rsx! { Footer { start: rsx! { "left" } } });
    assert_eq!(
        html,
        "<div class=\"actions\">left<span class=\"actions-spacer\"></span></div>"
    );
}
