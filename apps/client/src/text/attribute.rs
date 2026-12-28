// SPDX-License-Identifier: AGPL-3.0-only
//! The value of an attribute that holds a name: `aria-label`, `title`,
//! `placeholder`.
//!
//! An attribute is one string, so the name is not a node of its own as it is in
//! an element. Each name goes through [`plain_name`] and sits in one isolate,
//! so it cannot turn the words of the page around it. The result is a
//! [`Message`]: the layer made it, and a component takes it.

use super::names::plain_name;
use super::pieces::Part;
use super::shown::{Message, UserText};

/// First strong isolate: opens the isolate a name is wrapped in.
const FIRST_STRONG_ISOLATE: char = '\u{2068}';
/// Pop directional isolate: closes it.
const POP_ISOLATE: char = '\u{2069}';

/// The name `name` as it sits in an attribute: as [`plain_name`] makes it, in
/// one isolate. The renderer escapes the quotes.
#[must_use]
pub fn attr_text(name: &UserText) -> Message {
    let mut out = String::with_capacity(name.as_str().len() + 6);
    out.push(FIRST_STRONG_ISOLATE);
    out.push_str(&plain_name(name.as_str()));
    out.push(POP_ISOLATE);
    Message::new(out)
}

/// The value of an attribute made from the sentence `parts`: its words as
/// they are and each name through [`attr_text`].
#[must_use]
pub fn attr_sentence(parts: &[Part]) -> Message {
    Message::new(
        parts
            .iter()
            .map(|part| match part {
                Part::Words(words) => words.as_str().to_owned(),
                Part::Name(name) => attr_text(name).as_str().to_owned(),
            })
            .collect(),
    )
}
