// SPDX-License-Identifier: AGPL-3.0-only
//! A choice of the settings pages that the device keeps, and what its page says
//! of the last one.
//!
//! The screen asks the place that keeps the choice to write it first, then
//! tells the model how that went: a write that failed changes nothing.

use super::settings::require_page;
use super::{Page, Shell, ShellEffect, Step};

/// The setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredChoice<T> {
    /// The choice.
    pub value: T,
    /// The last choice on the open page could not be written.
    pub not_saved: bool,
}

impl<T: Copy> StoredChoice<T> {
    /// The setting `value`, with no choice made on the page.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self {
            value,
            not_saved: false,
        }
    }

    /// What is left when the page closes: the choice.
    pub(super) const fn left(self) -> Self {
        Self::new(self.value)
    }
}

/// The place that keeps a choice of `page` answered for `value`: `kept` is
/// whether the write worked. `choice` names the setting.
pub(super) fn kept<T: Copy>(
    shell: &Shell,
    page: Page,
    choice: fn(&mut Shell) -> &mut StoredChoice<T>,
    value: T,
    kept: bool,
) -> Step {
    require_page(shell, page)?;
    let mut next = shell.clone();
    let choice = choice(&mut next);
    if kept {
        *choice = StoredChoice::new(value);
    } else {
        choice.not_saved = true;
    }
    Ok((next, ShellEffect::None))
}
