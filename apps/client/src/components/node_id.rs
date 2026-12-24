// SPDX-License-Identifier: AGPL-3.0-only
//! The row that labels a node by the end of its id.

use super::facts::Fact;
use super::texts::texts;
use crate::text::UserText;
use crate::text::first_run::node as key;

/// The row that names a node id by its `end`, to label a node that was already
/// compared. A node nobody compared is shown with its whole id, never so.
#[must_use]
pub fn id_ends(end: &str) -> Fact {
    let words = texts();
    Fact::new(
        words.plain(key::ID_LABEL),
        UserText::new(format!("{}{end}", words.plain(key::ID_ENDS))),
    )
}
