// SPDX-License-Identifier: AGPL-3.0-only
//! Which cursors of a list of accounts still hold (ADR 0028 section 2.9): the contact list, the
//! list of message requests, the list of contacts to send and the list of conversations, each with
//! a [`Revisions`] of its own.
//!
//! A cursor is a position in the order of the list, and every call reads the list anew. When the
//! order changed between two calls (a contact was added, a fetched name moved a row, a request
//! was accepted or deleted), the old position would skip an account or give one twice, with no
//! sign. So the owner thread remembers the order of the accounts of the list it read last and
//! numbers every change of it with a [`Revision`]. A cursor carries the revision it was made at,
//! and a page refuses a cursor of another one.
//!
//! Two orders are compared account by account, whatever form the list names an account in (an
//! [`AccountId`], or the 32 bytes of a conversation counter), with no digest: orders that differ
//! never share a revision, and a cursor, which is public data, holds nothing that is derived from
//! the contacts.
//! A trust state or a name that changes and moves no row changes no order, so the cursors hold
//! and the next page shows the state of the moment.

use crate::identifiers::AccountId;

/// The number of one order of a list in one owner thread. It carries the number of that thread
/// (as a `ReceiverId` does), so a revision of one handle is never one of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::handle) struct Revision {
    owner: u64,
    number: u64,
}

/// What the owner thread remembers of a list it read last: the order of its accounts and the
/// revision of that order. It holds the accounts of the user and never leaves the thread: no
/// `Debug`, no `Clone`.
pub(in crate::handle) struct Revisions<A = AccountId> {
    current: Revision,
    accounts: Vec<A>,
}

impl<A: PartialEq> Revisions<A> {
    /// No list was read yet in the owner thread `owner`: the order of a list with no account.
    pub(in crate::handle) const fn new(owner: u64) -> Self {
        Self {
            current: Revision { owner, number: 0 },
            accounts: Vec::new(),
        }
    }

    /// The revision of `accounts`, the order of the list that was just read: the one of the last
    /// read when the order is the same, and a new one when it is not.
    pub(in crate::handle) fn of(&mut self, accounts: Vec<A>) -> Revision {
        if accounts != self.accounts {
            // Wrapping on purpose. A number comes back only after 2^64 changes of the order in
            // one owner thread, which no profile reaches; a counter that stopped at its end would
            // give two orders one revision from then on, which is the fault this module prevents.
            self.current.number = self.current.number.wrapping_add(1);
            self.accounts = accounts;
        }
        self.current
    }

    /// The revision of the order of the last read.
    #[cfg(test)]
    pub(super) const fn current(&self) -> Revision {
        self.current
    }
}

#[cfg(test)]
mod tests;
