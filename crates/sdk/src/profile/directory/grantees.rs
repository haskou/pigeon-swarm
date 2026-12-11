// SPDX-License-Identifier: AGPL-3.0-only
//! The accounts a write grant of this device may go to: the accepted
//! correspondents this profile holds a contact of (ADR 0021 section 2.5; spec
//! section 4.5.7; row W8 of section 3.2.1). The one enumeration of them: the
//! correspondent records of `correspondents::accepted_account_ids`, each with
//! its contact, never this profile's own account. The rotation grants each of
//! them, the settle of owed acknowledgements lists their owed entries, and the
//! linking provisioning carries those that have no trust record
//! (`correspondents.rs`). The contacts of strangers are never read.
//!
//! A damaged contact or correspondent record is skipped and counted, never an
//! error: it must not hold the rotation of a mailbox nor make an account
//! impossible to link. Only a database failure stops the read.

use pigeon_crypto::account::AccountId;
use pigeon_store::correspondents::{self, AcceptedAccounts};

use crate::{error::SdkError, profile::Profile};

impl Profile {
    /// The accepted correspondents this profile holds a contact of, never its
    /// own account (see the module documentation), strictly ascending by their
    /// bytes, with how many records could not be read. Errors: [`SdkError::Store`]
    /// for a failure of the database.
    pub(crate) fn grantees(&self) -> Result<AcceptedAccounts, SdkError> {
        let listed = correspondents::accepted_account_ids(&self.database)?;
        let mut accounts: Vec<AccountId> = listed
            .accounts
            .into_iter()
            .filter(|account| account != self.account_id())
            .collect();
        accounts.sort_unstable_by_key(|account| *account.as_bytes());
        Ok(AcceptedAccounts {
            accounts,
            skipped: listed.skipped,
        })
    }
}

#[cfg(test)]
mod damage;
#[cfg(test)]
mod tests;
