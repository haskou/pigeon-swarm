// SPDX-License-Identifier: AGPL-3.0-only
//! What the language page of the settings says of the last choice.
//!
//! The choice of language changes the whole app at once, with no Save. The
//! screen first asks the place that keeps the choice to write it, and tells
//! the model how that went: a write that worked is shown as saved, and one
//! that failed is shown as not changed. The language itself is not in the
//! model; the page reads it from the words of the window, so a failed write
//! cannot move the choice.

use super::settings::require_page;
use super::{Page, Shell, ShellEffect, Step};
use crate::text::Language;

/// What the language page says of the last choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    /// No choice was made on this page yet.
    None,
    /// The choice was written and the app changed to this language.
    Saved(Language),
    /// The choice could not be written; the app kept its language.
    NotChanged,
}

/// The place that keeps the choice answered for `language`: `kept` is whether
/// the write worked.
pub(super) fn kept(shell: &Shell, language: Language, kept: bool) -> Step {
    require_page(shell, Page::Language)?;
    let mut next = shell.clone();
    if let Some(open) = next.settings.as_mut() {
        open.language = if kept {
            Note::Saved(language)
        } else {
            Note::NotChanged
        };
    }
    Ok((next, ShellEffect::None))
}
