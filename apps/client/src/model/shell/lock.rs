// SPDX-License-Identifier: AGPL-3.0-only
//! Locking the app: the account closes and the shell goes.
//!
//! The press asks the chat port to lock: it stops every call in flight and
//! closes the account. While it runs, every press of the person is refused.
//! When the answer comes, nothing of the unlocked account stays: the shell
//! becomes the shell of a new window, with no contact, no draft, no message
//! text and no card, and the effect tells the window to go back to the unlock
//! screen.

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

/// The chat port answered `lock`: the account is closed.
pub(super) fn locked(shell: &Shell) -> Step {
    if !shell.locking {
        return Err(Refusal::Unexpected);
    }
    Ok((Shell::new(), ShellEffect::ReturnToUnlock))
}
