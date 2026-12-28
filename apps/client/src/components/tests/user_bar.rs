// SPDX-License-Identifier: AGPL-3.0-only
//! The user bar: the own name as isolated text, the status in words, and the
//! user menu that the whole bar opens.

use dioxus::prelude::*;

use crate::components::icon::IconName;
use crate::components::user_bar::{LinkTone, MenuRow, UserBar};
use crate::components::user_colour::UserColour;
use crate::test_probes::{msg, render, rule_body, user};

/// The two rows of the menu of a test.
pub(crate) fn rows() -> (MenuRow, MenuRow) {
    (
        MenuRow {
            form: "settings",
            icon: IconName::Sliders,
            label: msg("User settings"),
        },
        MenuRow {
            form: "lock",
            icon: IconName::Lock,
            label: msg("Lock Pigeon Swarm"),
        },
    )
}

fn bar(tone: LinkTone) -> String {
    let (settings, lock) = rows();
    render(move || {
        rsx! {
            UserBar {
                name: user("Sam Rivera"),
                status: msg("Connected"),
                tone,
                label: msg("User menu"),
                settings: settings.clone(),
                lock: lock.clone(),
            }
        }
    })
}

#[test]
fn the_bar_shows_the_own_name_and_the_status_in_words() {
    let html = bar(LinkTone::Up);
    assert!(
        html.contains("<span class=\"avatar avatar-32\" aria-hidden=\"true\">S</span>"),
        "{html}"
    );
    assert!(
        html.contains("<p class=\"user-bar-name\"><bdi>Sam Rivera</bdi></p>"),
        "{html}"
    );
    assert!(
        html.contains("<p class=\"user-bar-status up\" id=\"user-bar-status\"><span class=\"status-dot\" aria-hidden=\"true\"></span><span>Connected</span></p>"),
        "{html}"
    );
}

#[test]
fn the_whole_bar_is_one_button_that_opens_the_menu_and_is_described_by_the_status() {
    let html = bar(LinkTone::Up);
    assert!(
        html.starts_with(
            "<button type=\"button\" class=\"user-bar\" popovertarget=\"user-menu\" aria-label=\"User menu\" aria-describedby=\"user-bar-status\">"
        ),
        "{html}"
    );
    let end = html.find("</button>").expect("the bar ends");
    assert!(html[..end].contains("user-bar-name"), "{html}");
    assert!(html[..end].contains("user-bar-status"), "{html}");
}

#[test]
fn the_press_on_the_account_is_the_one_way_to_the_menu() {
    let html = bar(LinkTone::Up);
    assert_eq!(html.matches("popovertarget=").count(), 1, "{html}");
    // The bar draws no second mark of a menu beside the account.
    let end = html.find("</button>").expect("the bar ends");
    assert!(!html[..end].contains("<svg"), "{html}");
    // A button of the page: Tab reaches it, Enter and the space bar press it.
    assert!(!html[..end].contains("tabindex"), "{html}");
}

#[test]
fn the_menu_is_a_popover_with_settings_first_and_lock_after_a_line() {
    let html = bar(LinkTone::Up);
    let menu = &html[html.find("<div id=\"user-menu\"").expect("the menu")..];
    assert!(
        menu.starts_with("<div id=\"user-menu\" class=\"user-menu\" popover=\"auto\" role=\"group\" aria-label=\"User menu\">"),
        "{menu}"
    );
    let settings = menu
        .find("<button type=\"submit\" class=\"user-menu-row\" form=\"settings\" autofocus=true>")
        .expect("the settings row, which takes the focus");
    let line = menu.find("class=\"user-menu-line\"").expect("the line");
    let lock = menu
        .find("<button type=\"submit\" class=\"user-menu-row\" form=\"lock\">")
        .expect("the lock row");
    assert!(settings < line && line < lock, "{menu}");
    assert!(menu.contains("<span>User settings</span>"), "{menu}");
    assert!(menu.contains("<span>Lock Pigeon Swarm</span>"), "{menu}");
}

#[test]
fn no_part_of_the_menu_asks_for_the_arrow_keys() {
    let html = bar(LinkTone::Up);
    assert!(!html.contains("role=\"menu"), "{html}");
}

#[test]
fn the_bar_has_no_separate_settings_button() {
    let html = bar(LinkTone::Up);
    assert!(!html.contains("icon-button"), "{html}");
    assert_eq!(html.matches("form=\"settings\"").count(), 1, "{html}");
}

#[test]
fn each_tone_has_its_class() {
    for (tone, class) in [
        (LinkTone::Up, "user-bar-status up"),
        (LinkTone::Waiting, "user-bar-status waiting"),
        (LinkTone::Down, "user-bar-status down"),
    ] {
        assert_eq!(tone.class(), class);
        assert!(bar(tone).contains(&format!("class=\"{class}\"")));
    }
}

#[test]
fn the_words_of_the_state_wrap_and_are_never_cut() {
    let css = include_str!("../../../assets/app.css");
    let status = rule_body(css, ".user-bar-status").expect("the status has a rule");
    assert!(status.contains("white-space: normal;"), "{status}");
    // The tones change the colour alone.
    let rules = ["", ".up", ".waiting", ".down"]
        .map(|tone| rule_body(css, &format!(".user-bar-status{tone}")).unwrap_or_default());
    for cuts in ["overflow", "nowrap", "ellipsis", "height", "line-clamp"] {
        assert!(!rules.iter().any(|rule| rule.contains(cuts)), "{rules:?}");
    }
}

#[test]
fn the_bar_fills_the_own_avatar_with_the_own_colour() {
    let colour = UserColour::of(&[0xEE; 32]);
    let (settings, lock) = rows();
    let html = render(move || {
        rsx! {
            UserBar {
                name: user("Sam Rivera"),
                status: msg("Connected"),
                tone: LinkTone::Up,
                label: msg("User menu"),
                settings: settings.clone(),
                lock: lock.clone(),
                colour,
            }
        }
    });
    assert!(
        html.contains(
            "<span class=\"avatar avatar-32\" aria-hidden=\"true\" style=\"background-color:#6e3d70;\">S</span>"
        ),
        "{html}"
    );
}
