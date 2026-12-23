// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of the side column.

use super::{Refusal, Shell, ShellEffect, Step, add, chats, requests};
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
    pub(in crate::model) fn replaced(page: ContactPage, asked: &[AccountKey]) -> Self {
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

    /// These contacts while a read of the list runs.
    pub(in crate::model) fn reading(&self) -> Self {
        Self {
            loading: true,
            again: false,
            ..self.clone()
        }
    }

    /// These contacts after a read that failed: the rows stay.
    pub(in crate::model) fn failed(&self, fault: ListFault) -> Self {
        Self {
            loading: false,
            again: false,
            fault: Some(fault),
            ..self.clone()
        }
    }

    /// These contacts with the rows of `page` after them. A row that is shown
    /// already keeps its place.
    pub(in crate::model) fn followed_by(&self, page: ContactPage) -> Self {
        let held = |line: &ContactLine| self.rows.iter().any(|row| row.account == line.account);
        let mut rows = self.rows.clone();
        rows.extend(page.rows.into_iter().filter(|line| !held(line)));
        Self {
            rows,
            unreadable: page.unreadable,
            more: page.more,
            loading: false,
            again: false,
            fault: None,
            asked: self.asked.clone(),
        }
    }
}

/// The answer of `contacts` from the first page: the rows are replaced, or the
/// fault is kept and the rows stay. What changed the contacts changed the names
/// or the trust of the chats too, so they are read next, after the message
/// requests when those are read first. The answer of a read that something
/// overtook is dropped, and the list is read again.
pub(super) fn loaded(
    shell: &Shell,
    answer: Result<ContactPage, ListFault>,
) -> (Shell, ShellEffect) {
    if shell.contacts.again {
        let next = Shell {
            contacts: shell.contacts.reading(),
            ..shell.clone()
        };
        let keep = shell.contacts.rows.len();
        return (next, ShellEffect::LoadContacts { keep });
    }
    let next = match answer {
        Ok(page) => {
            let mut read = shell.clone().with_lines(&page.rows);
            add::renamed(&mut read, &page.rows);
            Shell {
                contacts: Contacts::replaced(page, &shell.contacts.asked),
                ..read
            }
        }
        Err(fault) => Shell {
            contacts: shell.contacts.failed(fault),
            ..shell.clone()
        },
    };
    requests::after_contacts(next.after_a_read(shell).chats_due())
}

/// "Show more contacts": the page after the rows is read, first of the chats
/// and, once they are read to their end, of the contacts. Nothing is read while
/// a read runs, or when the rows are the whole list.
pub(super) fn more(shell: &Shell) -> Step {
    if let Some(cursor) = shell.chats.more {
        return chats::more(shell, cursor);
    }
    let Some(cursor) = shell.contacts.more else {
        return Err(Refusal::Unexpected);
    };
    if shell.contacts.loading {
        return Err(Refusal::Busy);
    }
    let next = Shell {
        contacts: shell.contacts.reading(),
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
            let read = shell.clone().with_lines(&page.rows);
            let next = Shell {
                contacts: shell.contacts.followed_by(page),
                ..read
            };
            (next, ShellEffect::None)
        }
        Err(ListFault::Changed) => {
            let next = Shell {
                contacts: shell.contacts.reading(),
                ..shell.clone()
            };
            let keep = shell.contacts.rows.len();
            (next, ShellEffect::LoadContacts { keep })
        }
        Err(fault) => {
            let next = Shell {
                contacts: shell.contacts.failed(fault),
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
