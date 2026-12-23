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
//! - [`MessageBody`] draws a message: one `p` with `dir="auto"` per line, and
//!   only as much as [`cut`] gives; under a message that is longer stands the
//!   box that says so. A line that is cut stays one `p`.
//! - [`Written`] draws a text that has a small limit of its own, a bio, in the
//!   same way and whole.
//! - [`attr_text`] makes the value of an attribute from a name, and
//!   [`attr_sentence`] from a sentence with names: each name goes through
//!   [`plain_name`] and sits in one isolate. Both belong to the translation
//!   layer, which makes the `Message` a component takes.
//! - The text of a person is a [`UserText`]: making one marks it, and no
//!   component takes a name as a plain string.

use dioxus::prelude::*;

use super::cut_note::CutNote;
use super::hold::{Added, AddedSize};
pub use crate::text::attribute::{attr_sentence, attr_text};
use crate::text::cut::{Block, DrawnLine, cut};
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

/// A text the client did not write that is short by its own limit, such as a
/// bio: all of it, drawn as a message is.
#[component]
pub fn Written(text: UserText) -> Element {
    let last = text.as_str().matches('\n').count();
    rsx! {
        div { class: "message-body",
            for (rank, line) in text.as_str().split('\n').enumerate() {
                p { dir: "auto", {line_text(line, rank == last)} }
            }
        }
    }
}

/// The text of the paragraph of `line`. An empty line has a line feed as its
/// text, for an engine copies nothing for an empty paragraph. The last line of
/// the whole text, `is_last`, stays empty: its paragraph is copied as the line
/// feed before it.
const fn line_text(line: &str, is_last: bool) -> &str {
    if line.is_empty() && !is_last {
        "\n"
    } else {
        line
    }
}

/// `parts` as the value of a class attribute; `None` when there is none.
#[must_use]
pub fn classes<const N: usize>(parts: [Option<&'static str>; N]) -> Option<String> {
    let parts: Vec<&str> = parts.into_iter().flatten().collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// One line of a message: a paragraph, with a direction of its own. A line that
/// is cut has an element for each part, and no direction in any of them. The
/// part of the piece `focus` takes the focus. `edge` is the last piece that was
/// there before the view was held, when this was the last line of it. `is_last`
/// as in [`line_text`].
fn paragraph(
    line: &DrawnLine<'_>,
    focus: Option<usize>,
    edge: Option<usize>,
    is_last: bool,
) -> Element {
    let from = Added::Text { whole: false }.from();
    let last = line.parts.last().map(|(piece, _)| *piece);
    let inside = edge.filter(|_| last > edge);
    rsx! {
        p {
            dir: "auto",
            class: (edge.is_some() && inside.is_none()).then_some(from),
            if line.split {
                for (rank, (piece, part)) in line.parts.iter().enumerate() {
                    span {
                        key: "{piece}",
                        class: classes([
                            (rank > 0).then_some("message-piece"),
                            (inside == Some(*piece)).then_some(from),
                        ]),
                        tabindex: (rank > 0).then_some("-1"),
                        autofocus: rank > 0 && focus == Some(*piece),
                        "{part}"
                    }
                }
            } else {
                for (_, part) in line.parts.iter() {
                    {line_text(part, is_last)}
                }
            }
        }
    }
}

/// The lines of `block`; `focus` and `edge` as in [`paragraph`]. `ends` says
/// that the whole text ends with this block.
fn lines(block: &Block<'_>, focus: Option<usize>, edge: Option<usize>, ends: bool) -> Element {
    let last = block.lines.len();
    rsx! {
        for (number, line) in (1..).zip(&block.lines) {
            {paragraph(line, focus, edge.filter(|_| number == last), ends && number == last)}
        }
    }
}

/// A message the client did not write: one paragraph per line, each with the
/// direction of its own first strong character. A link in it is text and
/// never an anchor.
///
/// The first `pieces` pieces of the text are drawn. While a part of it is left,
/// the box of the client stands under the text and outside it: `form` is the id
/// of its form, and its button calls `onmore`. `completed` says that the last
/// press drew the last piece: that piece takes the focus, for the box is gone.
/// `before` says that the view is held, and how many pieces there were then.
#[component]
pub fn MessageBody(
    text: UserText,
    #[props(default = 1)] pieces: usize,
    #[props(default)] completed: bool,
    #[props(default)] before: Option<usize>,
    form: String,
    onmore: Callback<()>,
) -> Element {
    let shown = cut(text.as_str(), pieces);
    let blocks = shown.blocks();
    let goes_on = shown.pieces.last().is_some_and(|piece| piece.goes_on);
    let last = completed.then_some(shown.pieces.len());
    let (part, block) = if goes_on { (last, None) } else { (None, last) };
    // The last block that was there before, and with it the last line.
    let edge = before.and_then(|before| {
        let of = blocks.iter().rfind(|block| block.piece <= before)?;
        Some((of.piece, before))
    });
    let edge_of = |one: &Block<'_>| {
        edge.filter(|(of, _)| *of == one.piece)
            .map(|(_, before)| before)
    };
    let last_block = blocks.last().map(|block| block.piece);
    let ends = |one: &Block<'_>| shown.whole && last_block == Some(one.piece);
    let added = Added::Text { whole: shown.whole };
    rsx! {
        div { class: classes([Some("message-body"), before.map(|_| added.to())]),
            for one in blocks.iter().take(1) {
                {lines(one, part, edge_of(one), ends(one))}
            }
            for one in blocks.iter().skip(1) {
                div {
                    key: "{one.piece}",
                    class: "message-piece",
                    tabindex: "-1",
                    autofocus: block == Some(one.piece),
                    {lines(one, part, edge_of(one), ends(one))}
                }
            }
        }
        if !shown.whole {
            CutNote { form, onmore }
        }
        if before.is_some() {
            AddedSize { added }
        }
    }
}
