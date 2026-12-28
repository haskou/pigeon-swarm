// SPDX-License-Identifier: AGPL-3.0-only
//! Locking the app: the account leaves the shell, then it is closed.
//!
//! The press drops the whole shell, so nothing of the account is drawn from
//! then on: no contact, no draft, no message text, no card and no name. Only
//! what the unlock screen has to say is decided there and kept: what became of
//! the messages ([`Dropped`]) and the own display name (`name_to_keep`), which
//! the page of the lock does not show. Then the chat port stops every call in
//! flight and closes the account. While locking, accept the lock result and
//! record the first device removal for the unlock screen. Ignore other late
//! replies and runtime events.
//! The full rule stands at `closing`. The answer of the lock tells the window
//! to go back to the unlock screen.
//!
//! The page keeps the text typed in a composer and says only whether the box
//! of the open chat is empty ([`FieldWord`](super::FieldWord)): a filled box is
//! a draft that the lock drops. What was typed in the last moment before the
//! press, when the page had not said it yet, is not known. Of a chat that is
//! not open the model knows only the drafts it holds itself: a text that could
//! not be stored, and one put back after a full history whose text in the
//! profile is gone. A message that was refused is no draft while the box is
//! empty: its text is in the profile, and the chat shows it after the unlock.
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
use crate::port::chat::{ChatEvent, ContactName, LinkState, Me, StartFault, signed_name};
use crate::text::names::cut_name;

/// The messages the press of "Lock" dropped, for the unlock screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dropped {
    /// A text the person had not sent, in a message box.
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

/// The own display name as the unlock screen shows it after a lock, cut short.
/// `None` for a person with none, or with one that is not shown as a name: the
/// username never takes its place, because an account is found by it.
fn name_to_keep(me: &Me) -> Option<ContactName> {
    let signed = me.name.as_ref()?;
    signed_name(signed.text(), |text| ContactName::chosen(cut_name(text)))
}

/// The one way a lock starts: everything of the account goes, and what the unlock
/// screen says is kept. `removed` says that this device was removed from it: it
/// can be in other hands, so no name is kept.
fn start(shell: &Shell, removed: bool) -> (Shell, ShellEffect) {
    (
        Shell {
            locking: true,
            removed,
            dropped: Dropped {
                draft: shell.holds_a_draft(),
                unanswered: shell.waits_for_a_send(),
            },
            own_name: shell
                .me
                .as_ref()
                .filter(|_| !removed)
                .and_then(name_to_keep),
            password: shell.password.after_lock(),
            ..Shell::new()
        },
        ShellEffect::Lock,
    )
}

/// "Lock" was pressed.
pub(super) fn press(shell: &Shell) -> (Shell, ShellEffect) {
    start(shell, false)
}

/// This device was removed from the account: the app locks as at a press, and
/// the unlock screen says why. A removal told during a lock is of [`closing`].
pub(super) fn removed(shell: &Shell) -> (Shell, ShellEffect) {
    start(shell, true)
}

impl Shell {
    /// `true` when a message box holds a text that a lock drops: the one of the
    /// open chat, as the page said, or one that the model holds itself.
    #[must_use]
    pub fn holds_a_draft(&self) -> bool {
        let open = self.chat().map(|chat| {
            let composer = self.composer(chat.with);
            let filled = chat.field.is_filled(composer.form);
            (chat.with, composer.holds_a_draft(filled))
        });
        open.is_some_and(|(_, held)| held)
            || self
                .composers
                .iter()
                .filter(|(account, _)| open.is_none_or(|(with, _)| with != **account))
                .any(|(_, composer)| composer.holds_a_draft(None))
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

/// An event while the account closes. Two are taken: the answer of the lock, which
/// ends it, and the first word that this device was removed from the account, from
/// the link, the opening or the start. After that word the lock goes on, the name
/// is dropped, and the unlock screen says the removal. A press is refused as
/// busy, and every other late reply and event, a second removal too, as
/// unexpected.
pub(super) fn closing(shell: &Shell, event: &ShellEvent) -> Step {
    match event {
        ShellEvent::Port(PortAnswer::Locked) => Ok((
            Shell::new(),
            ShellEffect::ReturnToUnlock {
                draft_dropped: shell.dropped.draft,
                send_unanswered: shell.dropped.unanswered,
                removed: shell.removed,
                password: shell.password.doubt,
                own_name: shell.own_name.clone(),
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
                    own_name: None,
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
