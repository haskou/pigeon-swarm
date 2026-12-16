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
//!   [`plain_name`] and sits in one isolate. Both belong to the translation
//!   layer, which makes the `Message` a component takes.
//! - The text of a person is a [`UserText`]: making one marks it, and no
//!   component takes a name as a plain string.

use dioxus::prelude::*;

pub use crate::text::attribute::{attr_sentence, attr_text};
use crate::text::names::plain_name;
use crate::text::{Part, UserText};

/// A name or a username the client did not write, as isolated text.
#[component]
pub fn Untrusted(text: UserText) -> Element {
    let shown = plain_name(text.as_str());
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
pub fn MessageBody(text: UserText) -> Element {
    rsx! {
        div { class: "message-body",
            for line in text.as_str().split('\n') {
                p { dir: "auto", "{line}" }
            }
        }
    }
}
