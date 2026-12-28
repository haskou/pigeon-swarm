// SPDX-License-Identifier: AGPL-3.0-only
//! Whether the chat list shows the last message of each chat and its time, and
//! what the privacy page says of the last choice.
//!
//! The screen asks the place that keeps the choice to write it first, then
//! tells the model how that went: a write that failed changes nothing.

use super::settings::require_page;
use super::{Page, Shell, ShellEffect, Step};

/// The setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Previews {
    /// The list shows the last message of a chat and its time.
    pub shown: bool,
    /// The last choice on the open page could not be written.
    pub not_saved: bool,
}

impl Previews {
    /// The setting `shown`, with no choice made on the page.
    #[must_use]
    pub const fn new(shown: bool) -> Self {
        Self {
            shown,
            not_saved: false,
        }
    }
}

/// The place that keeps the choice answered for `shown`: `kept` is whether the
/// write worked.
pub(super) fn kept(shell: &Shell, shown: bool, kept: bool) -> Step {
    require_page(shell, Page::Privacy)?;
    let previews = if kept {
        Previews::new(shown)
    } else {
        Previews {
            not_saved: true,
            ..shell.previews
        }
    };
    let next = Shell {
        previews,
        ..shell.clone()
    };
    Ok((next, ShellEffect::None))
}
