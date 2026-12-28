// SPDX-License-Identifier: AGPL-3.0-only
//! How a number or an id is read aloud: the text of an `aria-label`.

use crate::text::spoken::{SpokenWords, spell_group};

/// A number or an id of groups apart by a space, for a screen reader: every group spelled one
/// character at a time with the words of `words`, with a pause between groups. Every screen
/// that reads a number or an id aloud uses this one function.
#[must_use]
pub fn spoken(number: &str, words: &SpokenWords) -> String {
    number
        .split_whitespace()
        .map(|group| spell_group(group, words).as_str().to_owned())
        .collect::<Vec<_>>()
        .join("; ")
}
