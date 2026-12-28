// SPDX-License-Identifier: AGPL-3.0-only
//! At which messages of a group a chat names the sender, and what the
//! accessibility page says of the last choice.
//!
//! The screen asks the place that keeps the choice to write it first, then
//! tells the model how that went: a write that failed changes nothing.

use super::settings::require_page;
use super::{Page, Shell, ShellEffect, Step};
use crate::port::senders::SenderPlace;

/// The setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Senders {
    /// Where the name and the avatar stand.
    pub place: SenderPlace,
    /// The last choice on the open page could not be written.
    pub not_saved: bool,
}

impl Senders {
    /// The setting `place`, with no choice made on the page.
    #[must_use]
    pub const fn new(place: SenderPlace) -> Self {
        Self {
            place,
            not_saved: false,
        }
    }
}

/// The place that keeps the choice answered for `place`: `kept` is whether the
/// write worked.
pub(super) fn kept(shell: &Shell, place: SenderPlace, kept: bool) -> Step {
    require_page(shell, Page::Accessibility)?;
    let senders = if kept {
        Senders::new(place)
    } else {
        Senders {
            not_saved: true,
            ..shell.senders
        }
    };
    let next = Shell {
        senders,
        ..shell.clone()
    };
    Ok((next, ShellEffect::None))
}
