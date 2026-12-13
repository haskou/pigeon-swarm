// SPDX-License-Identifier: AGPL-3.0-only
//! The user bar: the own name as isolated text, the status in words, and the
//! settings button that is not built yet.

use dioxus::prelude::*;

use crate::components::user_bar::{LinkTone, UserBar};
use crate::components::user_colour::UserColour;
use crate::test_probes::{msg, render, user};

fn bar(tone: LinkTone) -> String {
    render(move || {
        rsx! {
            UserBar {
                name: user("Sam Rivera"),
                status: msg("Connected"),
                tone,
                settings_form: "settings",
                settings_label: msg("User settings"),
                settings_marker: "settings-marker",
            }
        }
    })
}

#[test]
fn the_bar_shows_the_own_name_and_the_status_in_words() {
    let html = bar(LinkTone::Up);
    assert!(
        html.starts_with(
            "<div class=\"user-bar\"><span class=\"avatar avatar-32\" aria-hidden=\"true\">S</span>"
        ),
        "{html}"
    );
    assert!(
        html.contains("<p class=\"user-bar-name\"><bdi>Sam Rivera</bdi></p>"),
        "{html}"
    );
    assert!(
        html.contains("<p class=\"user-bar-status up\"><span class=\"status-dot\" aria-hidden=\"true\"></span><span>Connected</span></p>"),
        "{html}"
    );
    assert!(
        html.contains("<button type=\"submit\" class=\"icon-button\" form=\"settings\" aria-label=\"User settings\" aria-disabled=\"true\" aria-describedby=\"settings-marker\"><svg"),
        "{html}"
    );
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
fn the_bar_fills_the_own_avatar_with_the_own_colour() {
    let colour = UserColour::of(&[0xEE; 32]);
    let html = render(move || {
        rsx! {
            UserBar {
                name: user("Sam Rivera"),
                status: msg("Connected"),
                tone: LinkTone::Up,
                settings_form: "settings",
                settings_label: msg("User settings"),
                settings_marker: "settings-marker",
                colour,
            }
        }
    });
    assert!(
        html.starts_with(
            "<div class=\"user-bar\"><span class=\"avatar avatar-32\" aria-hidden=\"true\" style=\"background-color:#6e3d70;\">S</span>"
        ),
        "{html}"
    );
}
