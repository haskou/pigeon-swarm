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

use super::{Read, Refusal, Save, Shell, ShellEffect, Step, devices, keep, nodes, profile};
use crate::text::Language;

/// The page of the settings that is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// The account page: the own profile and the own username, which can be
    /// changed from it, and the account number.
    Account,
    /// The devices of the account.
    Devices,
    /// The security and recovery page: the protection of this device and the
    /// paper copy of the recovery seed.
    Security,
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
    let username_open = shell.username.open;
    next.username.leave();
    next.leave_security();
    if let Some(open) = next.settings.as_mut() {
        open.page = page;
        // What a Cancel or a refused number left is dropped with the page; a
        // save that failed keeps its form, beside its notice.
        if page != Page::Privacy && open.save == Save::Idle {
            open.form = None;
        }
        if page == Page::Language && settings.page != Page::Language {
            open.language = Note::None;
        }
    }
    // The devices, the nodes and the profile are read each time their page
    // is opened from another page, and a press on the page that is open
    // changes nothing. The page of the own username lies over the Account
    // page, so "My account" leads back from it.
    if page == Page::Devices && settings.page != Page::Devices {
        return Ok(devices::open(&next));
    }
    if page == Page::Nodes && settings.page != Page::Nodes {
        return Ok(nodes::open(&next));
    }
    if page == Page::Account && (settings.page != Page::Account || username_open) {
        return Ok(profile::open(&next));
    }
    // The settings may have opened at another page: the space is read when the
    // privacy page is first opened, and again after a read that failed.
    // The setting that refuses strangers is read each time.
    if page == Page::Privacy && settings.page != Page::Privacy {
        if let Some(open) = next.settings.clone()
            && matches!(open.read, Read::NotAsked | Read::Failed(_))
        {
            return Ok(keep::privacy(&next, open));
        }
        return Ok((next.reading_strangers(), ShellEffect::None));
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
