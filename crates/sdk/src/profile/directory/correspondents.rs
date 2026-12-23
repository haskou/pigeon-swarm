// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of ADR 0021 section 2.5: the accounts this
//! device started a conversation with, replied to, or added as a contact. Only
//! their active devices are sent a write grant; a stranger whose first message
//! was never answered gets none. Only a user action writes the set; a received
//! first message makes its sender a contact, never a correspondent. Every one of
//! those actions goes through one function (`stored_contacts/accept.rs`), which
//! refuses an account marked changed. Kept by `pigeon_store::correspondents`,
//! read by one enumeration (`grantees.rs`).

use pigeon_crypto::account::AccountId;
use pigeon_store::correspondents;

use crate::identifiers::AccountId as SdkAccountId;
use crate::{error::SdkError, profile::Profile};

impl Profile {
    /// Makes `peer` an accepted correspondent: the user started a conversation
    /// with it, replied to it, or added it as a contact. Adding one again
    /// changes nothing.
    ///
    /// # Errors
    /// `ChangedIdentityNotAccepted` for an account marked changed that is no
    /// accepted correspondent yet; `Store` (`CorrespondentMalformed`; the stored
    /// record is not overwritten).
    pub(crate) fn add_correspondent_crypto(&self, peer: &AccountId) -> Result<(), SdkError> {
        self.accept_account(peer)
    }

    /// Makes `peer` an accepted correspondent: the user started a conversation
    /// with it, replied to it, or added it as a contact. Adding one again
    /// changes nothing.
    ///
    /// # Errors
    /// [`SdkError::ChangedIdentityNotAccepted`] for an account marked changed
    /// that is no accepted correspondent yet: the user compares its safety
    /// number and reconfirms it first. `Store` (`CorrespondentMalformed`; the
    /// stored record is not overwritten).
    pub fn add_correspondent(&self, peer: &SdkAccountId) -> Result<(), SdkError> {
        self.add_correspondent_crypto(peer.as_crypto())
    }

    /// Whether `peer` is an accepted correspondent.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `CorrespondentMalformed`, `Sqlite`; a malformed
    /// record is never read as "not a correspondent".
    pub(crate) fn is_correspondent_crypto(&self, peer: &AccountId) -> Result<bool, SdkError> {
        Ok(correspondents::contains(&self.database, peer)?)
    }

    /// Whether `peer` is an accepted correspondent.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `CorrespondentMalformed`, `Sqlite`; a malformed
    /// record is never read as "not a correspondent".
    pub fn is_correspondent(&self, peer: &SdkAccountId) -> Result<bool, SdkError> {
        self.is_correspondent_crypto(peer.as_crypto())
    }
}

mod carried;
mod fanout;
#[cfg(test)]
mod fanout_plants;

#[cfg(test)]
mod blob_probe;
#[cfg(test)]
mod tests;
