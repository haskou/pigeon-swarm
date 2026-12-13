// SPDX-License-Identifier: AGPL-3.0-only
//! The not-built marker (inline and panel) and the development notice.

use dioxus::prelude::*;

use crate::components::icon::IconName;
use crate::components::marker::{DevBuildNotice, MarkerKind, TodoMarker};
use crate::test_probes::{Page, english, render};
use crate::text::common::marker;
use crate::text::first_run::not_built;

fn inline() -> String {
    render(|| {
        rsx! { TodoMarker { what: not_built::RESTORE_FROM_SEED } }
    })
}

fn panel() -> String {
    render(|| {
        rsx! {
            TodoMarker {
                what: not_built::NODE_REACH_CHECK,
                kind: MarkerKind::Panel,
            }
        }
    })
}

#[test]
fn an_inline_marker_shows_the_icon_and_the_words() {
    let html = inline();
    assert!(html.starts_with("<span class=\"todo-marker\""), "{html}");
    assert!(
        html.contains(&format!("d=\"{}\"", IconName::Build.path())),
        "{html}"
    );
    assert!(html.contains("<span>Not built yet</span>"), "{html}");
    assert!(!html.contains("data-"), "{html}");
}

#[test]
fn an_inline_marker_is_a_tab_stop_named_after_the_part() {
    let html = inline();
    assert!(html.contains("tabindex=\"0\""), "{html}");
    assert!(
        html.contains("aria-label=\"Not built yet: Restoring with your recovery seed\""),
        "{html}"
    );
    assert!(
        html.contains("title=\"Restoring with your recovery seed\""),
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
            "<span class=\"todo-panel-detail\">Checking that the node can be reached before your account is made</span>"
        ),
        "{html}"
    );
    assert!(html.contains("class=\"icon icon-22\""), "{html}");
}

#[test]
fn a_panel_marker_is_a_tab_stop_named_after_the_part() {
    let html = panel();
    assert!(html.contains("tabindex=\"0\""), "{html}");
    assert!(
        html.contains("aria-label=\"Not built yet: Checking that the node can be reached before your account is made\""),
        "{html}"
    );
}

#[test]
fn a_marker_with_an_anchor_has_the_id_a_control_can_name() {
    for kind in [MarkerKind::Inline, MarkerKind::Panel] {
        let html = render(move || {
            rsx! { TodoMarker { what: not_built::LINK_DEVICE, kind, anchor: "open-marker" } }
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
            rsx! { TodoMarker { what: not_built::LINK_DEVICE, kind } }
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
    assert_eq!(english().plain(marker::NOT_BUILT), "Not built yet");
    assert_eq!(
        english().filled(marker::NOT_BUILT_LABEL, not_built::NODE_SAVED),
        "Not built yet: Saving the node address. It is kept until you quit"
    );
}

#[test]
fn the_development_notice_shows_its_text() {
    let html = render(|| rsx! { DevBuildNotice {} });
    assert_eq!(
        english().plain(marker::DEV_BUILD_NOTICE),
        "Development build, test accounts only"
    );
    assert!(
        html.starts_with("<p class=\"dev-notice\" role=\"note\">"),
        "{html}"
    );
    assert!(
        html.contains("<span>Development build, test accounts only</span>"),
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
