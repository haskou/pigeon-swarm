// SPDX-License-Identifier: AGPL-3.0-only
//! The logo: the one picture of the client.
//!
//! The picture is a file of the program, served to the page from the closed
//! list of embedded assets under [`LOGO_PATH`]. This is the only place of the
//! client that sets the source of an image, and the source is this constant.

use dioxus::prelude::*;

/// The path of the logo in the page.
pub const LOGO_PATH: &str = "/logo.png";

/// The logo at the size of the welcome screen, 112 px. It is decoration: the
/// title beside it names the app.
#[component]
pub fn Logo() -> Element {
    rsx! {
        img { class: "logo", src: LOGO_PATH, alt: "", width: "112", height: "112" }
    }
}
