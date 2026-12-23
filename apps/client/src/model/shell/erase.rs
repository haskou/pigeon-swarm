// SPDX-License-Identifier: AGPL-3.0-only
//! Deleting the history of one chat: the list of chats to pick from, the
//! confirmation, the call, and what shows after it.
//!
//! Nothing is deleted before the confirmation, and the confirmation names the
//! chat. The deletion removes the history of that chat from this device only:
//! the contact stays, and its other person keeps their own copy. After it the
//! conversation of that chat opens, empty, with the text that was typed for it
//! still in its box; a deletion asked from the details stays on the details.

use super::conversation::Forget;
use super::{Main, Op, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::AccountKey;
use crate::port::space::ClearFault;

/// The dialog of the deletion, over the shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Erase {
    /// The list of chats: "Delete the history of which chat?".
    Choosing,
    /// The confirmation for the chat `with`. `fault` says why the deletion
    /// before it failed; nothing was removed then, and the same button tries
    /// again.
    Asking {
        /// The chat whose history goes.
        with: AccountKey,
        /// Why the last deletion failed.
        fault: Option<ClearFault>,
    },
    /// The deletion of the history of `with` runs, for the operation `op`.
    Deleting {
        /// The chat whose history goes.
        with: AccountKey,
        /// The operation that asked.
        op: Op,
    },
}

impl Shell {
    /// The contact of the open chat or of the open details.
    fn open_contact(&self) -> Option<AccountKey> {
        match &self.main {
            Main::Conversation(chat) => Some(chat.with),
            Main::Contact(details) => Some(details.account),
            Main::Home | Main::Requests(_) => None,
        }
    }

    /// Whether no dialog and no page lies over the shell: the one rule that
    /// every press which opens a dialog or a page asks.
    pub(super) fn uncovered(&self) -> bool {
        self.add.is_none()
            && self.erase.is_none()
            && self.removal.is_none()
            && self.request_ask.is_none()
            && self.alias.is_none()
            && self.settings.is_none()
    }
}

/// "Delete chat history" in the details, and "Delete the history of this
/// chat" on the notice of a full chat: the confirmation for the open chat.
pub(super) fn ask_open(shell: &Shell) -> Step {
    if !shell.uncovered() {
        return Err(Refusal::Unexpected);
    }
    let with = shell
        .open_contact()
        .filter(|account| shell.holds(*account))
        .ok_or(Refusal::Unexpected)?;
    Ok((
        Shell {
            erase: Some(Erase::Asking { with, fault: None }),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// "Delete the history of a chat" on the notice of a full history: the list
/// of chats. A shell with no chat has nothing to delete.
pub(super) fn choose(shell: &Shell) -> Step {
    if !shell.uncovered() || (shell.contacts.rows.is_empty() && shell.chats.rows.is_empty()) {
        return Err(Refusal::Unexpected);
    }
    Ok((
        Shell {
            erase: Some(Erase::Choosing),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// A chat of the list: its confirmation.
pub(super) fn picked(shell: &Shell, account: AccountKey) -> Step {
    if shell.erase != Some(Erase::Choosing) || !shell.holds(account) {
        return Err(Refusal::Unexpected);
    }
    Ok((
        Shell {
            erase: Some(Erase::Asking {
                with: account,
                fault: None,
            }),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// "Cancel", the cross or the backdrop: nothing is deleted. A deletion that
/// runs cannot be cancelled.
pub(super) fn cancel(shell: &Shell) -> Step {
    match shell.erase {
        Some(Erase::Choosing | Erase::Asking { .. }) => Ok((
            Shell {
                erase: None,
                ..shell.clone()
            },
            ShellEffect::None,
        )),
        Some(Erase::Deleting { .. }) => Err(Refusal::Busy),
        None => Err(Refusal::Unexpected),
    }
}

/// "Delete history": the one press that deletes.
pub(super) fn confirm(shell: &Shell) -> Step {
    let Some(Erase::Asking { with, .. }) = shell.erase else {
        return Err(if matches!(shell.erase, Some(Erase::Deleting { .. })) {
            Refusal::Busy
        } else {
            Refusal::Unexpected
        });
    };
    let mut next = shell.clone();
    let op = next.take_op();
    next.erase = Some(Erase::Deleting { with, op });
    Ok((next, ShellEffect::DeleteHistory { op, with }))
}

/// The answer of `delete_history` of the operation `op`. Only the deletion
/// that waits takes it. A failure leaves the confirmation open with the
/// reason; a success closes it, makes room, and shows the chat, empty.
pub(super) fn deleted(
    shell: &Shell,
    op: Op,
    with: AccountKey,
    answer: Result<(), ClearFault>,
) -> Step {
    if shell.erase != Some(Erase::Deleting { with, op }) {
        return Err(Refusal::Unexpected);
    }
    let fault = match answer {
        Ok(()) => return Ok(emptied(shell, with)),
        Err(fault) => fault,
    };
    Ok((
        Shell {
            erase: Some(Erase::Asking {
                with,
                fault: Some(fault),
            }),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// This shell after the history of `with` is gone: what it kept of that chat
/// is dropped, the notices of a full history are lifted, and the chat shows,
/// read again, unless its details are open. The contact stays: it keeps a row
/// when its chat leaves the list.
fn emptied(shell: &Shell, with: AccountKey) -> (Shell, ShellEffect) {
    let mut next = shell.clone().with_room_made(None);
    next.erase = None;
    next.forget_chat(with, Forget::History);
    if let Some(row) = next.row(with).cloned()
        && !next.contacts.rows.iter().any(|row| row.account == with)
    {
        next.contacts.rows.push(row);
    }
    // The start of the deleted message goes now, not with the next read, which
    // can fail and keeps the rows then.
    next.chats.rows.retain(|row| row.contact.account != with);
    let next = next.chats_due();
    if matches!(&next.main, Main::Contact(details) if details.account == with) {
        return (next, ShellEffect::None);
    }
    next.opening(with)
}
