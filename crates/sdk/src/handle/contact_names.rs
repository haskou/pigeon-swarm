// SPDX-License-Identifier: AGPL-3.0-only
//! The names of all contacts through the owned handle, for the marks of names that look equal
//! ([`NameKey`](crate::NameKey)): one read of every contact, and the signal that a name may have
//! changed (ADR 0028 section 2.9).
//!
//! The pages of the contact list are no answer to "is there another contact with this name": a
//! contact with an equal name can be on a page that nobody read. A front end takes the signal,
//! reads every name once, and then reads again only the contacts that the signal names.

use std::future::Future;

use tokio::sync::broadcast::{Receiver, error::RecvError};

use super::{ContactRow, Handle, HandleError, local_read::LocalRead};
use crate::{identifiers::AccountId, messenger::ContactListing};

/// Every contact of the profile, each as a row of the contact list. No `Debug`, `Display`, `Clone`
/// or `Serialize`: it holds the contacts of the user.
pub struct ContactNames {
    rows: Vec<ContactRow>,
    unreadable: usize,
}

impl ContactNames {
    /// The contacts, in the order of the bytes of their accounts.
    #[must_use]
    pub fn rows(&self) -> &[ContactRow] {
        &self.rows
    }

    /// The contacts, moved out.
    #[must_use]
    pub fn into_rows(self) -> Vec<ContactRow> {
        self.rows
    }

    /// How many contacts have no row because a record of theirs does not read back, by the rule of
    /// [`ContactListPage::unreadable`](super::ContactListPage::unreadable). Above 0 the names are
    /// not complete, and no name may be called the only one of its kind.
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }

    /// The names of `listing`.
    pub(super) fn of(listing: ContactListing) -> Self {
        Self {
            rows: listing.contacts.into_iter().map(ContactRow::of).collect(),
            unreadable: listing.unreadable,
        }
    }
}

/// What a front end that keeps the names of the contacts has to read again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a front end must act on each: a third one must break its build, never fall into a default arm"
)]
pub enum ContactNameChange {
    /// Every name ([`Handle::contact_names`]): the first answer, and the answer after more changes
    /// than are kept for a reader.
    Every,
    /// The names of this account, which was added, deleted, renamed or fetched. It may show the
    /// name it had, and it may be an account that is no contact.
    Of(AccountId),
}

/// Tells a front end which names of contacts to read again. Made by
/// [`Handle::contact_name_changes`]. It never keeps the owner thread alive: it ends when that
/// thread does.
#[derive(Debug)]
pub struct ContactNameChanges {
    receiver: Receiver<AccountId>,
    /// Whether the first answer was given.
    started: bool,
}

impl ContactNameChanges {
    /// The changes that `source` gives from now on.
    pub(super) fn from_now_on(source: &Receiver<AccountId>) -> Self {
        Self {
            receiver: source.resubscribe(),
            started: false,
        }
    }

    /// Waits for the next change. The first answer is [`ContactNameChange::Every`], at once, so a
    /// front end that takes the changes and then reads what they name misses nothing in between.
    /// `None` once the owner thread ended and the last change was given.
    pub async fn next(&mut self) -> Option<ContactNameChange> {
        if !self.started {
            self.started = true;
            return Some(ContactNameChange::Every);
        }
        match self.receiver.recv().await {
            Ok(account) => Some(ContactNameChange::Of(account)),
            Err(RecvError::Lagged(_)) => {
                // The read of every name that this asks for holds the changes that are left.
                self.receiver = self.receiver.resubscribe();
                Some(ContactNameChange::Every)
            }
            Err(RecvError::Closed) => None,
        }
    }
}

impl Handle {
    /// The names of all contacts in one read, whatever their number: the accounts that
    /// [`Handle::contact_list`] lists, with the same rows and the same count of what cannot be
    /// read, and no page.
    ///
    /// **Bounds.** It asks no node and costs what one page of the list costs, whatever its size.
    /// Measured with 1000 contacts with a held profile (release build, x86-64 Linux, AMD Ryzen 7
    /// 7800X3D, 2026-12): 1.2 ms a contact for the first read of an open account, which
    /// checks every signature, and 0.39 ms for a read of the list or of the names after it
    /// (ADR 0028 section 2.9, "Values").
    ///
    /// A row holds two names of at most 128 bytes and a username of at most 24, and only the user
    /// adds contacts: a stranger with a message request is none. A front end reads it once and
    /// then follows [`Handle::contact_name_changes`].
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] when the database fails, never a shorter list. A
    /// contact whose records do not read back is counted ([`ContactNames::unreadable`]).
    pub fn contact_names(
        &self,
    ) -> impl Future<Output = Result<ContactNames, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::ContactNames { reply })
    }

    /// Tells which names of contacts to read again, from now on: after every commit that added or
    /// deleted a contact, set or removed the name the user gave it, or held a newer profile of it.
    ///
    /// The names of one account are read with [`Handle::contact_profile`], which refuses an
    /// account that is no contact, [`Handle::contact_local_name`] and
    /// [`Handle::contact_row`]. The changes come beside a long receive; the reads wait for
    /// no node.
    #[must_use]
    pub fn contact_name_changes(&self) -> ContactNameChanges {
        ContactNameChanges::from_now_on(&self.name_changes)
    }
}
