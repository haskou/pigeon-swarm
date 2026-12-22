// SPDX-License-Identifier: AGPL-3.0-only
//! The pages of the settings, and what the language page says of the last
//! choice.
//!
//! The choice of language changes the whole app at once, with no Save. The
//! screen first asks the place that keeps the choice to write it, and tells
//! the model how that went: a write that worked is shown as saved, and one
//! that failed is shown as not changed. The language itself is not in the
//! model; the page reads it from the words of the window, so a failed write
//! cannot move the choice.

use super::{Refusal, Shell, ShellEffect, Step, devices, nodes};
use crate::text::Language;

/// The page of the settings that is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// The account page: the account number and the own username.
    Account,
    /// The devices of the account.
    Devices,
    /// The privacy page, with the message history.
    Privacy,
    /// The language page.
    Language,
    /// The nodes of the account, and the way to use another.
    Nodes,
}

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

/// A menu item of the settings: its page opens.
pub(super) fn show(shell: &Shell, page: Page) -> Step {
    let settings = shell.settings.as_ref().ok_or(Refusal::Unexpected)?;
    let mut next = shell.clone();
    if let Some(open) = next.settings.as_mut() {
        open.page = page;
        if page == Page::Language && settings.page != Page::Language {
            open.language = Note::None;
        }
    }
    // The devices and the nodes are read each time their page is opened from
    // another page, and a press on the page that is open changes nothing.
    if page == Page::Devices && settings.page != Page::Devices {
        return Ok(devices::open(&next));
    }
    if page == Page::Nodes && settings.page != Page::Nodes {
        return Ok(nodes::open(&next));
    }
    Ok((next, ShellEffect::None))
}

/// The place that keeps the choice answered for `language`: `kept` is whether
/// the write worked.
pub(super) fn kept(shell: &Shell, language: Language, kept: bool) -> Step {
    let settings = shell.settings.as_ref().ok_or(Refusal::Unexpected)?;
    if settings.page != Page::Language {
        return Err(Refusal::Unexpected);
    }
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
