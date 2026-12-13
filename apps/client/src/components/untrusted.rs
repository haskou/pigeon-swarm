// SPDX-License-Identifier: AGPL-3.0-only
//! The one way text the client did not write reaches the page.
//!
//! A name, a username or a message comes from another person or from the
//! node. It is drawn as a text node, never as markup, so a tag in it stays
//! text; and it is isolated, so a direction override in it ends where the
//! text ends and cannot turn the words around it.
//!
//! - [`plain_name`] is the one function that makes a name safe to draw: the
//!   direction controls are dropped, and a line or paragraph separator becomes a
//!   space. The profile rules let direction controls through, and one of them
//!   (a pop of an isolate followed by an override) would end the isolate the
//!   page puts around the name and turn the words after it.
//! - [`Untrusted`] draws a name or a username, through [`plain_name`], in a
//!   `bdi` element.
//! - [`Sentence`] draws a formatted sentence: the words as a text node and each
//!   name as an [`Untrusted`], at the place the message gives it.
//! - [`MessageBody`] draws a message: one `p` with `dir="auto"` per line.
//! - [`attr_text`] makes the value of an attribute from a name, and
//!   [`attr_sentence`] from a sentence with names: each name goes through
//!   [`plain_name`] and sits in one isolate.

use dioxus::prelude::*;

use crate::text::Part;
use crate::text::names::plain_name;

/// First strong isolate: opens the isolate [`attr_text`] wraps a value in.
const FIRST_STRONG_ISOLATE: char = '\u{2068}';
/// Pop directional isolate: closes it.
const POP_ISOLATE: char = '\u{2069}';

/// The value of an attribute made from `text`: the name as [`plain_name`]
/// makes it, in one isolate, so it cannot turn the words of the page around
/// it. The renderer escapes the quotes.
#[must_use]
pub fn attr_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 6);
    out.push(FIRST_STRONG_ISOLATE);
    out.push_str(&plain_name(text));
    out.push(POP_ISOLATE);
    out
}

/// The value of an attribute made from the sentence `parts`: its words as
/// they are and each name through [`attr_text`].
#[must_use]
pub fn attr_sentence(parts: &[Part]) -> String {
    parts
        .iter()
        .map(|part| match part {
            Part::Words(words) => words.clone(),
            Part::Name(name) => attr_text(name),
        })
        .collect()
}

/// A name or a username the client did not write, as isolated text.
#[component]
pub fn Untrusted(text: String) -> Element {
    let shown = plain_name(&text);
    rsx! {
        bdi { "{shown}" }
    }
}

/// A sentence with names in it, as `Texts::sentence` gives it. The words are a
/// text node; each name is an [`Untrusted`] at the place the message gives it,
/// so it is never parsed and never scanned.
#[component]
pub fn Sentence(parts: Vec<Part>) -> Element {
    rsx! {
        for part in parts {
            match part {
                Part::Words(words) => rsx! { "{words}" },
                Part::Name(name) => rsx! { Untrusted { text: name } },
            }
        }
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
