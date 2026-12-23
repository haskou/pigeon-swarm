// SPDX-License-Identifier: AGPL-3.0-only
//! The radio card: a native radio input, chosen or not when it appears.

use dioxus::prelude::*;

use crate::components::radio::RadioCard;
use crate::test_probes::{Page, msg, render};

fn card(chosen: bool) -> String {
    render(move || {
        rsx! {
            RadioCard {
                name: "find-me",
                value: "not-published",
                title: msg("Do not publish a username here"),
                text: msg("People can still add you with your contact card."),
                chosen,
            }
        }
    })
}

#[test]
fn a_radio_card_is_a_label_around_a_native_radio_input() {
    let html = card(false);
    assert!(
        html.starts_with("<label class=\"radio-card\"><input class=\"radio-input\" type=\"radio\""),
        "{html}"
    );
    assert!(html.contains("name=\"find-me\""), "{html}");
    assert!(html.contains("value=\"not-published\""), "{html}");
}

#[test]
fn a_radio_card_shows_its_title_and_its_sentence() {
    let html = card(false);
    assert!(
        html.contains("<span class=\"radio-title\">Do not publish a username here</span>"),
        "{html}"
    );
    assert!(
        html.contains(
            "<span class=\"radio-text\">People can still add you with your contact card.</span>"
        ),
        "{html}"
    );
}

#[test]
fn the_chosen_card_starts_checked() {
    let html = card(true);
    assert!(html.contains("initial_checked=true"), "{html}");
}

#[test]
fn a_card_that_is_not_chosen_starts_unchecked() {
    let html = card(false);
    assert!(html.contains("initial_checked=false"), "{html}");
    assert!(!html.contains("initial_checked=true"), "{html}");
}

#[test]
fn a_card_built_without_a_choice_starts_unchecked() {
    let html = render(|| {
        rsx! { RadioCard { name: "find-me", value: "by-name", title: msg("People can find me by name"), text: msg("Anyone finds you.") } }
    });
    assert!(html.contains("initial_checked=false"), "{html}");
}

#[test]
fn the_dot_is_decoration() {
    let html = card(true);
    assert!(
        html.contains("<span class=\"radio-dot\" aria-hidden=\"true\"></span>"),
        "{html}"
    );
}

#[test]
fn a_radio_card_listens_for_nothing() {
    let page = Page::open(|| {
        rsx! { RadioCard { name: "find-me", value: "by-name", title: msg("By name"), text: msg("Anyone.") } }
    });
    assert!(
        page.listener_kinds().is_empty(),
        "{:?}",
        page.listener_kinds()
    );
}

#[test]
fn a_card_holds_its_form_back_only_when_a_choice_is_required() {
    let html = |required| {
        render(move || {
            rsx! { RadioCard { name: "find-me", value: "by-name", title: msg("By name"), text: msg("Anyone."), required } }
        })
    };
    assert!(html(true).contains("required=true"), "{}", html(true));
    assert!(!html(false).contains("required=true"), "{}", html(false));
}

#[test]
fn a_card_takes_no_choice_only_while_it_is_disabled() {
    let html = |disabled| {
        render(move || {
            rsx! { RadioCard { name: "find-me", value: "by-name", title: msg("By name"), text: msg("Anyone."), disabled } }
        })
    };
    assert!(html(true).contains("disabled=true"), "{}", html(true));
    assert!(!html(false).contains("disabled=true"), "{}", html(false));
}
