// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts that still have something to send, read page by page (ADR 0021 section 2.6.2,
//! "What is left"; ADR 0028 section 2.9): a front end that restarted learns which conversations
//! to resend without asking a node and without a card.
//!
//! A page holds the contact graph of the user (which contacts have messages that did not reach
//! them), so it is classed secret: no `Debug`, `Display`, `Clone` or `Serialize`. The order is the
//! bytes of the account id, which no name or trust change moves; which cursors still hold is the
//! rule of `contact_list::revision`, with a [`Revisions`] of its own for this list.

use super::super::{
    ContactListPageSize, HandleError,
    contact_list::{Revision, Revisions, cut_page},
};
use crate::{identifiers::AccountId, messenger::ToSendKinds};

/// Where a page of the contacts to send starts: the number of rows before it, in the order of the
/// list the page before it was cut from. The owner thread alone makes it and it has no
/// constructor from numbers, so a caller can only hand back a cursor that a page gave it. It
/// names no contact. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToSendCursor {
    /// The order of the list the position counts in.
    revision: Revision,
    /// The number of rows before the page.
    position: usize,
}

/// One contact that still has something to send, and what. No `Debug`, `Display`, `Clone` or
/// `Serialize`: it names a contact of the user.
pub struct ToSendRow {
    account_id: AccountId,
    kinds: ToSendKinds,
}

impl ToSendRow {
    /// The account of the contact: the id every command on one contact takes.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Which kinds of unfinished row the contact holds: queued copies, kept texts, copies that
    /// await their acknowledgement.
    #[must_use]
    pub const fn kinds(&self) -> ToSendKinds {
        self.kinds
    }
}

/// One page of the contacts that have something to send, by ascending account bytes. No `Debug`,
/// `Display`, `Clone` or `Serialize`: it holds contacts of the user.
pub struct ToSendPage {
    rows: Vec<ToSendRow>,
    next: Option<ToSendCursor>,
}

impl ToSendPage {
    /// The rows of the page, in the order of the list.
    #[must_use]
    pub fn rows(&self) -> &[ToSendRow] {
        &self.rows
    }

    /// The rows of the page, moved out.
    #[must_use]
    pub fn into_rows(self) -> Vec<ToSendRow> {
        self.rows
    }

    /// Where the next page starts; `None` when this page reaches the end of the list.
    #[must_use]
    pub const fn next_cursor(&self) -> Option<ToSendCursor> {
        self.next
    }

    /// The page of `listed` (every contact with something to send, by ascending account bytes)
    /// that starts at `cursor` and holds at most `size` rows. `revisions` is what the owner thread
    /// remembers of the order of this list; this read becomes its last.
    ///
    /// # Errors
    /// [`HandleError::ToSendChanged`] for a cursor that was made at another order of the list, or
    /// by another owner thread.
    pub(in crate::handle) fn of(
        mut listed: Vec<(AccountId, ToSendKinds)>,
        cursor: Option<ToSendCursor>,
        size: ContactListPageSize,
        revisions: &mut Revisions,
    ) -> Result<Self, HandleError> {
        let cut = cut_page(
            revisions,
            listed.iter().map(|(account, _)| *account).collect(),
            cursor.map(|cursor| (cursor.revision, cursor.position)),
            size.rows(),
        )
        .ok_or(HandleError::ToSendChanged)?;
        let rows = listed
            .drain(cut.positions)
            .map(|(account_id, kinds)| ToSendRow { account_id, kinds })
            .collect();
        Ok(Self {
            rows,
            next: cut
                .next
                .map(|(revision, position)| ToSendCursor { revision, position }),
        })
    }
}

#[cfg(test)]
mod tests;
