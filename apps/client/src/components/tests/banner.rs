// SPDX-License-Identifier: AGPL-3.0-only
//! The protection banner: a warning that cannot be closed.

use dioxus::prelude::*;

use crate::components::banner::TierBanner;
use crate::test_probes::{Page, msg, render};

fn banner() -> String {
    render(|| {
        rsx! {
            TierBanner {
                title: msg("No hardware or system key store protects this account"),
                text: msg("Your data depends on your password alone. Use a long password."),
            }
        }
    })
}

#[test]
fn the_banner_is_a_warning_notice_with_its_two_texts() {
    let html = banner();
    assert!(
        html.starts_with("<div class=\"tier-banner\"><div class=\"note warn\" role=\"note\">"),
        "{html}"
    );
    assert!(
        html.contains(
            "<p class=\"note-title\">No hardware or system key store protects this account</p>"
        ),
        "{html}"
    );
    assert!(
        html.contains(
            "<p class=\"note-text\">Your data depends on your password alone. Use a long password.</p>"
        ),
        "{html}"
    );
}

#[test]
fn the_banner_has_no_control_that_could_close_it() {
    let html = banner();
    assert!(!html.contains("<button"), "{html}");
    assert!(!html.contains("<form"), "{html}");
    assert!(!html.contains("<details"), "{html}");
    let page = Page::open(|| rsx! { TierBanner { title: msg("T"), text: msg("X") } });
    assert!(
        page.listener_kinds().is_empty(),
        "{:?}",
        page.listener_kinds()
    );
}
