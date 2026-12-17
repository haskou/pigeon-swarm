// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of the side column.

use super::{Alias, Main, Refusal, Removal, Shell, ShellEffect, Step};
use crate::port::chat::{AccountKey, ContactLine, ContactPage, ContactsCursor, ListFault};

/// How many senders the shell remembers having asked the list about: the
/// newest.
pub const REQUEST_CAP: usize = 64;

/// The contacts the side column shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contacts {
    /// The rows, in the order of the port.
    pub rows: Vec<ContactLine>,
    /// How many contacts the store holds that this device cannot read.
    pub unreadable: usize,
    /// Where the page after the rows starts; `None` when the list ends with
    /// them.
    pub more: Option<ContactsCursor>,
    /// A read of the list runs: the first page again, or the page after the
    /// rows.
    pub loading: bool,
    /// Something changed the list while a read ran: the answer of that read
    /// is dropped and the list is read once more.
    pub again: bool,
    /// Why the last read failed; the rows of the read before stay.
    pub fault: Option<ListFault>,
    /// The senders a message of which already made the shell read the list and
    /// that no row showed since, oldest first, at most [`REQUEST_CAP`]: a
    /// sender on a page not scrolled to is asked about once, not per message.
    pub asked: Vec<AccountKey>,
}

impl Contacts {
    /// No contact yet.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            rows: Vec::new(),
            unreadable: 0,
            more: None,
            loading: false,
            again: false,
            fault: None,
            asked: Vec::new(),
        }
    }

    /// The list the first page `page` holds. A sender that a row shows now is
    /// no longer remembered as asked.
    pub(super) fn replaced(page: ContactPage, asked: &[AccountKey]) -> Self {
        let asked = asked
            .iter()
            .copied()
            .filter(|sender| !page.rows.iter().any(|row| row.account == *sender))
            .collect();
        Self {
            rows: page.rows,
            unreadable: page.unreadable,
            more: page.more,
            loading: false,
            again: false,
            fault: None,
            asked,
        }
    }
}

/// The answer of `contacts` from the first page: the rows are replaced, or the fault is kept and
/// the rows stay. The answer of a read that something overtook is dropped,
/// and the list is read again.
pub(super) fn loaded(
    shell: &Shell,
    answer: Result<ContactPage, ListFault>,
) -> (Shell, ShellEffect) {
    if shell.contacts.again {
        let next = Shell {
            contacts: Contacts {
                loading: true,
                again: false,
                ..shell.contacts.clone()
            },
            ..shell.clone()
        };
        let keep = shell.contacts.rows.len();
        return (next, ShellEffect::LoadContacts { keep });
    }
    let contacts = match answer {
        Ok(page) => Contacts::replaced(page, &shell.contacts.asked),
        Err(fault) => Contacts {
            loading: false,
            again: false,
            fault: Some(fault),
            ..shell.contacts.clone()
        },
    };
    // The details or the conversation of a contact the list no longer holds
    // show the home.
    let gone = |account| !contacts.rows.iter().any(|row| row.account == account);
    let main = match &shell.main {
        Main::Contact(details) if gone(details.account) => Main::Home,
        Main::Conversation(chat) if gone(chat.with) => Main::Home,
        Main::Contact(_) | Main::Conversation(_) | Main::Home => shell.main.clone(),
    };
    // The question about a contact the list no longer holds has nobody to name.
    let removal = match &shell.removal {
        Some(Removal::Asking { with, .. }) if gone(*with) => None,
        other => other.clone(),
    };
    let alias = match &shell.alias {
        Some(Alias::Asking { with, .. }) if gone(*with) => None,
        other => other.clone(),
    };
    (
        Shell {
            contacts,
            main,
            removal,
            alias,
            ..shell.clone()
        },
        ShellEffect::None,
    )
}

/// "Show more contacts": the page after the rows is read. Nothing is read
/// while a read runs, or when the rows are the whole list.
pub(super) fn more(shell: &Shell) -> Step {
    let Some(cursor) = shell.contacts.more else {
        return Err(Refusal::Unexpected);
    };
    if shell.contacts.loading {
        return Err(Refusal::Busy);
    }
    let next = Shell {
        contacts: Contacts {
            loading: true,
            ..shell.contacts.clone()
        },
        ..shell.clone()
    };
    Ok((next, ShellEffect::LoadMoreContacts(cursor)))
}

/// The answer of `contacts` after a cursor: its rows come after the rows
/// shown. The answer of a read that something overtook is dropped, and the
/// list is read again from its first page, as it is when the list changed
/// since the page before.
pub(super) fn more_loaded(
    shell: &Shell,
    answer: Result<ContactPage, ListFault>,
) -> (Shell, ShellEffect) {
    let answer = if shell.contacts.again {
        Err(ListFault::Changed)
    } else {
        answer
    };
    match answer {
        Ok(page) => {
            let mut rows = shell.contacts.rows.clone();
            // A row the shell shows already keeps its place.
            rows.extend(
                page.rows
                    .into_iter()
                    .filter(|line| !shell.holds(line.account)),
            );
            let next = Shell {
                contacts: Contacts {
                    rows,
                    unreadable: page.unreadable,
                    more: page.more,
                    loading: false,
                    again: false,
                    fault: None,
                    asked: shell.contacts.asked.clone(),
                },
                ..shell.clone()
            };
            (next, ShellEffect::None)
        }
        Err(ListFault::Changed) => {
            let next = Shell {
                contacts: Contacts {
                    loading: true,
                    again: false,
                    ..shell.contacts.clone()
                },
                ..shell.clone()
            };
            let keep = shell.contacts.rows.len();
            (next, ShellEffect::LoadContacts { keep })
        }
        Err(fault) => {
            let next = Shell {
                contacts: Contacts {
                    loading: false,
                    again: false,
                    fault: Some(fault),
                    ..shell.contacts.clone()
                },
                ..shell.clone()
            };
            (next, ShellEffect::None)
        }
    }
}

/// A message from `from` came in. A sender the list does not hold reads the
/// list again, once: a sender that a read was made for already (it is on a
/// page not scrolled to, or the library does not list it) reads nothing. While
/// a read runs, one more is queued after it, since the read that runs may have
/// started before the sender was added.
pub(super) fn heard_from(shell: &Shell, from: AccountKey) -> (Shell, ShellEffect) {
    if shell.holds(from) || shell.contacts.asked.contains(&from) {
        return (shell.clone(), ShellEffect::None);
    }
    let mut next = shell.clone();
    let asked = &mut next.contacts.asked;
    asked.push(from);
    let extra = asked.len().saturating_sub(REQUEST_CAP);
    asked.drain(..extra);
    next.reloading()
}
