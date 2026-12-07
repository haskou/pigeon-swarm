// SPDX-License-Identifier: AGPL-3.0-only
//! The logo: an image of the program, never of the network.

use dioxus::prelude::*;

use crate::components::logo::{LOGO_PATH, Logo};
use crate::test_probes::render;

#[test]
fn the_logo_is_the_embedded_picture_at_the_size_of_the_welcome_screen() {
    let html = render(|| rsx! { Logo {} });
    assert_eq!(
        html,
        "<img class=\"logo\" src=\"/logo.png\" alt=\"\" width=\"112\" height=\"112\"/>"
    );
}

#[test]
fn the_path_of_the_logo_is_a_path_of_the_page_itself() {
    assert!(LOGO_PATH.starts_with('/'));
    assert!(!LOGO_PATH.starts_with("//"));
    assert!(!LOGO_PATH.contains(':'));
}
