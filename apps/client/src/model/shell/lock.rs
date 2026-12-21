// SPDX-License-Identifier: AGPL-3.0-only
//! Locking the app: the account closes and the shell goes.
//!
//! The press asks the chat port to lock: it stops every call in flight and
//! closes the account. While it runs, every press of the person is refused.
//! When the answer comes, nothing of the unlocked account stays: the shell
//! becomes the shell of a new window, with no contact, no draft, no message
//! text and no card, and the effect tells the window to go back to the unlock
//! screen. The page keeps the text typed in a composer, so the model knows only
//! the drafts it holds itself: a text put back after a full history, and one
//! that was refused.

use super::{Refusal, Shell, ShellEffect, Step};

/// "Lock" was pressed.
pub(super) fn press(shell: &Shell) -> Step {
    if shell.locking {
        return Err(Refusal::Busy);
    }
    Ok((
        Shell {
            locking: true,
            ..shell.clone()
        },
        ShellEffect::Lock,
    ))
}

impl Shell {
    /// `true` when the shell holds a message the person has not sent: a text
    /// put back in a composer, or an own message that was not sent and waits
    /// for a retry.
    #[must_use]
    pub fn holds_a_draft(&self) -> bool {
        self.composers
            .values()
            .any(|composer| composer.refill.is_some())
            || self
                .pending
                .values()
                .flatten()
                .any(|pending| pending.failed.is_some())
    }
}

/// The chat port answered `lock`: the account is closed.
pub(super) fn locked(shell: &Shell) -> Step {
    if !shell.locking {
        return Err(Refusal::Unexpected);
    }
    Ok((
        Shell::new(),
        ShellEffect::ReturnToUnlock {
            draft_dropped: shell.holds_a_draft(),
        },
    ))
}
