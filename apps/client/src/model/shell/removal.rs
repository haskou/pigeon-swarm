// SPDX-License-Identifier: AGPL-3.0-only
//! Deleting a contact: the confirmation, the call, and what shows after it.
//!
//! Nothing is deleted before the confirmation, and the confirmation keeps
//! the name and the account number it opened with ([`Subject`]). The deletion removes the contact, its keys and the history of the
//! chat from this device (ADR 0011 section 2.6.7); the contact is told
//! nothing and can still write. After it the home shows, and the list of
//! contacts is read again.

use super::conversation::Forget;
use super::{Main, Op, Refusal, Shell, ShellEffect, Step, Subject};
use crate::port::chat::{AccountKey, DeleteFault};

/// The dialog of the deletion of a contact, over the shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removal {
    /// The confirmation for the contact `with`. `fault` says why the
    /// deletion before it failed; nothing was removed then, and the same
    /// button tries again.
    Asking {
        /// The contact that goes.
        with: Subject,
        /// Why the last deletion failed.
        fault: Option<DeleteFault>,
    },
    /// The deletion of `with` runs, for the operation `op`.
    Deleting {
        /// The contact that goes.
        with: Subject,
        /// The operation that asked.
        op: Op,
    },
}

/// "Delete" in the details: the confirmation for the contact of the details.
pub(super) fn ask(shell: &Shell) -> Step {
    if !shell.uncovered() {
        return Err(Refusal::Unexpected);
    }
    let Main::Contact(details) = &shell.main else {
        return Err(Refusal::Unexpected);
    };
    let row = shell.row(details.account).ok_or(Refusal::Unexpected)?;
    Ok((
        Shell {
            removal: Some(Removal::Asking {
                with: Subject::of(row),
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
    match shell.removal {
        Some(Removal::Asking { .. }) => Ok((
            Shell {
                removal: None,
                ..shell.clone()
            },
            ShellEffect::None,
        )),
        Some(Removal::Deleting { .. }) => Err(Refusal::Busy),
        None => Err(Refusal::Unexpected),
    }
}

/// "Delete contact": the one press that deletes.
pub(super) fn confirm(shell: &Shell) -> Step {
    let Some(Removal::Asking { with, .. }) = &shell.removal else {
        return Err(if matches!(shell.removal, Some(Removal::Deleting { .. })) {
            Refusal::Busy
        } else {
            Refusal::Unexpected
        });
    };
    let mut next = shell.clone();
    let op = next.take_op();
    next.removal = Some(Removal::Deleting {
        with: with.clone(),
        op,
    });
    let with = with.account;
    Ok((next, ShellEffect::DeleteContact { op, with }))
}

/// The answer of `delete_contact` of the operation `op`. Only the deletion
/// that waits takes it. A failure leaves the confirmation open with the
/// reason; a success closes it and drops what the shell kept of the contact.
pub(super) fn deleted(
    shell: &Shell,
    op: Op,
    with: AccountKey,
    answer: Result<(), DeleteFault>,
) -> Step {
    let subject = match &shell.removal {
        Some(Removal::Deleting {
            with: held,
            op: runs,
        }) if (held.account, *runs) == (with, op) => held.clone(),
        Some(Removal::Asking { .. } | Removal::Deleting { .. }) | None => {
            return Err(Refusal::Unexpected);
        }
    };
    let fault = match answer {
        Ok(()) => return Ok(gone(shell, with)),
        Err(fault) => fault,
    };
    Ok((
        Shell {
            removal: Some(Removal::Asking {
                with: subject,
                fault: Some(fault),
            }),
            ..shell.clone()
        },
        ShellEffect::None,
    ))
}

/// This shell after the contact `with` is deleted: its row, its details or
/// chat, and everything the shell kept for it are dropped, and the list is
/// read again.
fn gone(shell: &Shell, with: AccountKey) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    next.removal = None;
    next.contacts.rows.retain(|row| row.account != with);
    next.chats.rows.retain(|row| row.contact.account != with);
    let shows_it = match &next.main {
        Main::Contact(details) => details.account == with,
        Main::Conversation(chat) => chat.with == with,
        Main::Home | Main::Requests(_) => false,
    };
    if shows_it {
        next.main = Main::Home;
    }
    next.forget_chat(with, Forget::Contact);
    next.chats_due().reloading()
}
