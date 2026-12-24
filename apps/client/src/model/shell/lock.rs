// SPDX-License-Identifier: AGPL-3.0-only
//! Locking the app: the account leaves the shell, then it is closed.
//!
//! The press drops the whole shell, so nothing of the account is drawn from
//! then on: no contact, no draft, no message text, no card and no name. Only
//! what the unlock screen has to say about it is decided there and kept
//! ([`Dropped`]). Then the chat port stops every call in flight and closes the
//! account. While that runs every press, every late answer and every event of
//! the runtime is refused; the answer of the lock tells the window to go back
//! to the unlock screen. The page keeps the text typed in a composer, so the
//! model knows only the drafts it holds itself: a text that could not be stored,
//! and one put back after a full history whose text in the profile is gone. A
//! message that was refused is no draft: its text is in the profile, and the chat
//! shows it after the unlock.
//!
//! One thing outlives the press: whether it is known which password opens the
//! account. A lock can stop a change of the password before it started or wait
//! for its end, and is told neither.
//!
//! The app also locks by itself when this device was removed from the account,
//! whatever it is doing: over a dialog, a settings page and a call that runs.
//! The notice waits for the next unlock, so only the password reaches it. A
//! removal that is found while the account closes changes nothing but what the
//! unlock screen says.

use super::{Composer, PortAnswer, Refusal, Shell, ShellEffect, ShellEvent, Step};
use crate::port::chat::{ChatEvent, LinkState, StartFault};

/// The messages the press of "Lock" dropped, for the unlock screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dropped {
    /// A text the person had not sent, which this device holds nowhere else.
    pub draft: bool,
    /// A send without an answer, or with one that does not say whether it went
    /// out: the account library may have kept its message.
    pub unanswered: bool,
}

impl Dropped {
    /// No message was dropped.
    pub const NOTHING: Self = Self {
        draft: false,
        unanswered: false,
    };
}

/// "Lock" was pressed.
pub(super) fn press(shell: &Shell) -> (Shell, ShellEffect) {
    (
        Shell {
            locking: true,
            dropped: Dropped {
                draft: shell.holds_a_draft(),
                unanswered: shell.waits_for_a_send(),
            },
            password: shell.password.after_lock(),
            ..Shell::new()
        },
        ShellEffect::Lock,
    )
}

/// This device was removed from the account: the app locks as at a press, and
/// the unlock screen says why. A removal told during a lock is of [`closing`].
pub(super) fn removed(shell: &Shell) -> (Shell, ShellEffect) {
    let (shell, effect) = press(shell);
    (
        Shell {
            removed: true,
            ..shell
        },
        effect,
    )
}

impl Shell {
    /// `true` when a composer of the shell holds a text the person has not sent
    /// and that is nowhere else on this device.
    #[must_use]
    pub fn holds_a_draft(&self) -> bool {
        self.composers.values().any(Composer::holds_a_draft)
    }

    /// `true` when nobody knows whether a text of the person was stored, or a send
    /// of an own message has no answer, or one that does not say whether it went
    /// out.
    #[must_use]
    pub fn waits_for_a_send(&self) -> bool {
        self.composers.values().any(Composer::is_unanswered)
            || self
                .pending
                .values()
                .flatten()
                .any(|pending| pending.failed.is_none_or(|fault| !fault.nothing_went_out()))
    }
}

/// An event while the account closes: only the answer of the lock is taken, and
/// that this device was removed. The lock that runs goes on, and the unlock
/// screen says the removal.
pub(super) fn closing(shell: &Shell, event: &ShellEvent) -> Step {
    match event {
        ShellEvent::Port(PortAnswer::Locked) => Ok((
            Shell::new(),
            ShellEffect::ReturnToUnlock {
                draft_dropped: shell.dropped.draft,
                send_unanswered: shell.dropped.unanswered,
                removed: shell.removed,
                password: shell.password.doubt,
            },
        )),
        ShellEvent::Runtime(
            ChatEvent::Link(LinkState::DeviceRemoved)
            | ChatEvent::Opened(Err(StartFault::DeviceRemoved)),
        )
        | ShellEvent::Port(PortAnswer::Started(Err(StartFault::DeviceRemoved)))
            if !shell.removed =>
        {
            Ok((
                Shell {
                    removed: true,
                    ..shell.clone()
                },
                ShellEffect::None,
            ))
        }
        ShellEvent::User(_) => Err(Refusal::Busy),
        ShellEvent::Port(_)
        | ShellEvent::Runtime(_)
        | ShellEvent::End { .. }
        | ShellEvent::Field { .. }
        | ShellEvent::OverPage(_) => Err(Refusal::Unexpected),
    }
}
