// SPDX-License-Identifier: AGPL-3.0-only
//! The not-built marker (inline and panel) and the development notice.

use dioxus::prelude::*;

use crate::components::icon::IconName;
use crate::components::marker::{
    DEV_BUILD_CARD, DEV_BUILD_NOTICE, DevBuildNotice, MarkerKind, NOT_BUILT, TodoMarker,
};
use crate::test_probes::{Page, render};
use crate::todo_card;

fn inline() -> String {
    render(|| {
        rsx! { TodoMarker { card: todo_card!("PS-1819"), what: "Restore with your recovery seed" } }
    })
}

fn panel() -> String {
    render(|| {
        rsx! {
            TodoMarker {
                card: todo_card!("PS-1821"),
                what: "The check that the node can be reached",
                kind: MarkerKind::Panel,
            }
        }
    })
}

#[test]
fn an_inline_marker_shows_the_icon_the_words_and_the_card() {
    let html = inline();
    assert!(html.starts_with("<span class=\"todo-marker\""), "{html}");
    assert!(
        html.contains(&format!("d=\"{}\"", IconName::Build.path())),
        "{html}"
    );
    assert!(html.contains("<span>Not built yet</span>"), "{html}");
    assert!(
        html.contains("<span class=\"todo-card\">PS-1819</span>"),
        "{html}"
    );
    assert!(html.contains("data-card=\"PS-1819\""), "{html}");
}

#[test]
fn an_inline_marker_is_a_tab_stop_named_after_the_part() {
    let html = inline();
    assert!(html.contains("tabindex=\"0\""), "{html}");
    assert!(
        html.contains("aria-label=\"Not built yet: Restore with your recovery seed\""),
        "{html}"
    );
    assert!(
        html.contains("title=\"Restore with your recovery seed\""),
        "{html}"
    );
}

#[test]
fn a_panel_marker_says_in_a_visible_line_what_is_not_built() {
    let html = panel();
    assert!(html.starts_with("<div class=\"todo-panel\""), "{html}");
    assert!(
        html.contains("<span class=\"todo-panel-label\">Not built yet</span>"),
        "{html}"
    );
    assert!(
        html.contains(
            "<span class=\"todo-panel-detail\">The check that the node can be reached</span>"
        ),
        "{html}"
    );
    assert!(
        html.contains("<span class=\"todo-card\">PS-1821</span>"),
        "{html}"
    );
    assert!(html.contains("class=\"icon icon-22\""), "{html}");
}

#[test]
fn a_panel_marker_is_a_tab_stop_named_after_the_part() {
    let html = panel();
    assert!(html.contains("tabindex=\"0\""), "{html}");
    assert!(
        html.contains("aria-label=\"Not built yet: The check that the node can be reached\""),
        "{html}"
    );
}

#[test]
fn a_marker_with_an_anchor_has_the_id_a_control_can_name() {
    for kind in [MarkerKind::Inline, MarkerKind::Panel] {
        let html = render(move || {
            rsx! { TodoMarker { card: todo_card!("PS-051"), what: "The app", kind, anchor: "open-marker" } }
        });
        assert!(html.contains("id=\"open-marker\""), "{html}");
    }
}

#[test]
fn a_marker_without_an_anchor_has_no_id() {
    assert!(!inline().contains("id="), "{}", inline());
    assert!(!panel().contains("id="), "{}", panel());
}

#[test]
fn a_marker_does_nothing() {
    for kind in [MarkerKind::Inline, MarkerKind::Panel] {
        let page = Page::open(move || {
            rsx! { TodoMarker { card: todo_card!("PS-051"), what: "The app", kind } }
        });
        assert!(
            page.listener_kinds().is_empty(),
            "{:?}",
            page.listener_kinds()
        );
        let html = page.html();
        assert!(!html.contains("<button"), "{html}");
        assert!(!html.contains("<form"), "{html}");
    }
}

#[test]
fn the_words_of_a_marker_are_the_words_of_the_design() {
    assert_eq!(NOT_BUILT, "Not built yet");
}

#[test]
fn the_development_notice_shows_its_text_and_its_card() {
    let html = render(|| rsx! { DevBuildNotice {} });
    assert_eq!(DEV_BUILD_NOTICE, "Development build, test accounts only");
    assert_eq!(DEV_BUILD_CARD.id(), "PS-1838");
    assert!(
        html.starts_with("<p class=\"dev-notice\" role=\"note\" data-card=\"PS-1838\">"),
        "{html}"
    );
    assert!(
        html.contains("<span>Development build, test accounts only</span>"),
        "{html}"
    );
    assert!(
        html.contains("<span class=\"todo-card\">PS-1838</span>"),
        "{html}"
    );
}

#[test]
fn the_development_notice_cannot_be_closed() {
    let page = Page::open(|| rsx! { DevBuildNotice {} });
    assert!(
        page.listener_kinds().is_empty(),
        "{:?}",
        page.listener_kinds()
    );
    let html = page.html();
    assert!(!html.contains("<button"), "{html}");
    assert!(!html.contains("<details"), "{html}");
}
