// SPDX-License-Identifier: AGPL-3.0-only
//! The avatar: an initial on a flat fill, hidden from assistive technology.

use dioxus::prelude::*;

use crate::components::avatar::{Avatar, AvatarSize, NamelessAvatar, initial_of};
use crate::components::icon::IconName;
use crate::components::user_colour::UserColour;
use crate::test_probes::{render, user};

#[test]
fn an_avatar_is_its_initial_and_no_picture() {
    let html = render(|| rsx! { Avatar { initial: user("S"), size: AvatarSize::Px40 } });
    assert_eq!(
        html,
        "<span class=\"avatar avatar-40\" aria-hidden=\"true\">S</span>"
    );
    let small = render(|| rsx! { Avatar { initial: user("S"), size: AvatarSize::Px32 } });
    assert!(small.contains("class=\"avatar avatar-32\""), "{small}");
}

#[test]
fn the_initial_is_the_first_visible_character_in_upper_case() {
    assert_eq!(initial_of(&user("sam")), "S");
    assert_eq!(initial_of(&user("  \u{202e}ada")), "A");
    assert_eq!(initial_of(&user("éva")), "É");
    assert_eq!(initial_of(&user("")), "#");
    assert_eq!(initial_of(&user("\u{2066}\u{2069}")), "#");
    assert_eq!(initial_of(&user("\u{200d}")), "#");
    assert_eq!(initial_of(&user("\u{3000}\u{feff}")), "#");
    assert_eq!(initial_of(&user("\u{2060}\u{2067}ada")), "A");
}

#[test]
fn an_avatar_of_a_known_account_is_filled_with_the_darker_shade_of_its_colour() {
    let colour = UserColour::of(&[1; 32]);
    let html =
        render(move || rsx! { Avatar { initial: user("A"), size: AvatarSize::Px40, colour } });
    assert_eq!(
        html,
        "<span class=\"avatar avatar-40\" aria-hidden=\"true\" style=\"background-color:#2c5389;\">A</span>"
    );
}

#[test]
fn the_avatar_of_a_person_with_no_name_is_a_mark_on_the_same_fill() {
    let colour = UserColour::of(&[1; 32]);
    let html = render(move || rsx! { NamelessAvatar { size: AvatarSize::Px52, colour } });
    assert!(
        html.starts_with("<span class=\"avatar avatar-52\" aria-hidden=\"true\""),
        "{html}"
    );
    assert!(html.contains("background-color:#2c5389;"), "{html}");
    assert!(html.contains(IconName::User.path()), "{html}");
}
