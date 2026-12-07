// SPDX-License-Identifier: AGPL-3.0-only
//! The one way text the client did not write reaches the page.
//!
//! A name, a username or a message comes from another person or from the
//! node. It is drawn as a text node, never as markup, so a tag in it stays
//! text; and it is isolated, so a direction override in it ends where the
//! text ends and cannot turn the words around it.
//!
//! - [`Untrusted`] draws a name or a username in a `bdi` element.
//! - [`MessageBody`] draws a message: one `p` with `dir="auto"` per line.
//! - [`attr_text`] makes the value of an attribute: the direction controls of
//!   the text are dropped and the rest is wrapped in one isolate.

use dioxus::prelude::*;

/// First strong isolate: opens the isolate [`attr_text`] wraps a value in.
const FIRST_STRONG_ISOLATE: char = '\u{2068}';
/// Pop directional isolate: closes it.
const POP_ISOLATE: char = '\u{2069}';

/// Whether `character` changes the direction of the text around it: an
/// embedding, an override, an isolate, a mark or its pop.
#[must_use]
pub const fn is_direction_control(character: char) -> bool {
    matches!(
        character,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// The value of an attribute made from `text`: every direction control is
/// dropped, and the rest sits in one isolate, so it cannot turn the words of
/// the page around it. The renderer escapes the quotes.
#[must_use]
pub fn attr_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 6);
    out.push(FIRST_STRONG_ISOLATE);
    out.extend(text.chars().filter(|c| !is_direction_control(*c)));
    out.push(POP_ISOLATE);
    out
}

/// A name or a username the client did not write, as isolated text.
#[component]
pub fn Untrusted(text: String) -> Element {
    rsx! {
        bdi { "{text}" }
    }
}

/// A message the client did not write: one paragraph per line, each with the
/// direction of its own first strong character. A link in it is text and
/// never an anchor.
#[component]
pub fn MessageBody(text: String) -> Element {
    rsx! {
        div { class: "message-body",
            for line in text.split('\n') {
                p { dir: "auto", "{line}" }
            }
        }
    }
}
