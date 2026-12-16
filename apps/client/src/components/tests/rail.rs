// SPDX-License-Identifier: AGPL-3.0-only
//! The left bar: one Home button, a submit of its own form.

use dioxus::prelude::*;

use crate::components::rail::Rail;
use crate::test_probes::{msg, render};

#[test]
fn the_rail_holds_the_home_button_only() {
    let html = render(|| rsx! { Rail { form: "home", label: msg("Home"), selected: true } });
    assert!(
        html.starts_with(
            "<nav class=\"rail\"><button type=\"submit\" class=\"rail-home selected\" form=\"home\" aria-label=\"Home\" aria-current=\"page\"><img class=\"logo\""
        ),
        "{html}"
    );
    assert_eq!(html.matches("<button").count(), 1, "{html}");
    let plain = render(|| rsx! { Rail { form: "home", label: msg("Home"), selected: false } });
    assert!(plain.contains("class=\"rail-home\""), "{plain}");
    assert!(!plain.contains("aria-current"), "{plain}");
}
