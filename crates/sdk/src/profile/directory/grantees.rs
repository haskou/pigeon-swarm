// SPDX-License-Identifier: AGPL-3.0-only
//! The accounts a write grant of this device may go to: the accepted
//! correspondents this profile holds a contact of (ADR 0021 section 2.5; spec
//! section 4.5.7, "The steps are those of blocking"; row W8 of section 3.2.1).
//!
//! This is the one enumeration of them (holder SL-HOLD-PS502-r2 D2: the store
//! keeps no listing of the correspondents, so the question is asked per
//! contact): the contacts of `pigeon_store::contacts::stored_account_ids`, never
//! this profile's own account, filtered by `pigeon_store::correspondents::contains`.
//! The rotation grants each of them; the linking provisioning carries those of
//! them that have no trust record (`correspondents.rs`).
//!
//! A contact record or a correspondent record that is damaged is skipped and
//! counted, never an error: one damaged record must not hold the rotation of a
//! mailbox nor make an account impossible to link. Only a failure of the
//! database stops the read.

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    contacts, correspondents,
    error::{ContactError, StoreError},
};

use crate::{error::SdkError, profile::Profile};

/// The accounts a grant may go to, and how many records could not be read. It
/// holds the user's contact graph, so it has no `Debug`, `Clone`, `Display` or
/// `Serialize`.
pub(crate) struct Grantees {
    /// The accounts, strictly ascending by their bytes.
    pub(crate) accounts: Vec<AccountId>,
    /// The contacts whose contact record or correspondent record is damaged.
    pub(crate) skipped: usize,
}

impl Profile {
    /// The accepted correspondents this profile holds a contact of, never its
    /// own account (see the module documentation).
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database.
    pub(crate) fn grantees(&self) -> Result<Grantees, SdkError> {
        let mut accounts = Vec::new();
        let mut skipped = 0;
        for listed in contacts::stored_account_ids(&self.database)? {
            let Ok(account) = listed else {
                skipped += 1;
                continue;
            };
            if &account == self.account_id() {
                continue;
            }
            match correspondents::contains(&self.database, &account) {
                Ok(true) => accounts.push(account),
                Ok(false) => {}
                Err(StoreError::Contact(ContactError::CorrespondentMalformed)) => skipped += 1,
                Err(other) => return Err(other.into()),
            }
        }
        accounts.sort_unstable_by_key(|account| *account.as_bytes());
        Ok(Grantees { accounts, skipped })
    }
}

#[cfg(test)]
mod damage;
#[cfg(test)]
mod tests;
