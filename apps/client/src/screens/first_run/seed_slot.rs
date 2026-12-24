// SPDX-License-Identifier: AGPL-3.0-only
//! The seed on screen: the node that shows it and the place that holds that
//! node.
//!
//! The seed text exists in the UI in one place: the node `seed_grid` builds
//! inside the one call of the backend that shows a seed. The node is put into
//! a [`SeedSlot`] and drawn from there until the seed screen is left. The slot
//! is no signal, no prop, no context value and no model field: it cannot be
//! printed or copied, writing it redraws nothing, and only the root of the
//! flow, which owns it, can take the node out.
//!
//! While the seed is shown its text is live in the node, in the page of the
//! webview and in its helper processes. When it is dropped the node and every
//! buffer of the UI runtime that carried it are zeroed (the batch of page
//! changes is a wiping buffer, the channel that built it wipes its capacity,
//! and the global allocator zeroes every block that the Rust code frees). Not
//! wiped: the page and the helper processes of the webview, which this process
//! cannot reach, and, on Linux, the blocks that other code (`WebKitGTK`, `GLib`)
//! frees in this process (section 5.1 of the security rules of the client).

use std::cell::RefCell;

use dioxus::prelude::*;

use crate::port::first_run::{SeedSheet, spell_seed_group};
use crate::text::spoken::SpokenWords;

/// The place of the seed node. The root of the flow owns it.
pub struct SeedSlot(RefCell<Option<Element>>);

impl SeedSlot {
    /// A slot that holds nothing.
    #[must_use]
    pub const fn empty() -> Self {
        Self(RefCell::new(None))
    }

    /// Takes the node of a seed that was just shown. An earlier node is
    /// dropped.
    pub fn hold(&self, node: Element) {
        self.0.replace(Some(node));
    }

    /// The node for the seed screen to draw: the same node at every draw, so a
    /// later draw sends no seed text to the page again. Only the first-run
    /// screens can call it, and only their root does.
    #[must_use]
    pub(super) fn node(&self) -> Option<Element> {
        self.0.borrow().clone()
    }

    /// Drops the node.
    pub fn clear(&self) {
        self.0.replace(None);
    }

    /// `true` when no node is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.borrow().is_none()
    }
}

/// The node of one seed: its 16 groups in order, each with its number, its
/// four characters and its check letter in a box of its own.
///
/// Call it only inside the closure the backend hands the sheet to. It is one
/// tree of plain elements and text: no child component (a prop would hold the
/// text), no listener, and nothing is written anywhere else.
///
/// For a screen reader each group is a tab stop named "Group n" with its
/// characters spelled one by one and its check letter named as such; the
/// visible text is hidden from it, and the grid is no live region, so a group is
/// read only when it has the focus.
/// `words` is the spoken table, formatted before the seed was revealed: the
/// grid only picks from it, and each label carries the language of the table so
/// that a table that fell back to English is read with English sounds.
///
/// The check letter is the one the account library gave with the group. It is
/// seed material like the group, so this node is the only place that shows it.
pub(crate) fn seed_grid(sheet: &SeedSheet<'_>, words: &SpokenWords) -> Element {
    rsx! {
        ol { class: "seed-grid",
            for group in sheet.groups() {
                li {
                    class: "seed-group",
                    tabindex: "0",
                    lang: words.language().tag(),
                    "aria-label": "{words.group_label(group.number)}: {spell_seed_group(&group, words).as_str()}",
                    span { class: "seed-number", "aria-hidden": "true", "{group.number}" }
                    span { class: "seed-text", "aria-hidden": "true",
                        span { class: "seed-chars", "{group.data}" }
                        span { class: "seed-check", "{group.check}" }
                    }
                }
            }
        }
    }
}
