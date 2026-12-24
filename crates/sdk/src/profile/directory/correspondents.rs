// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of ADR 0021 section 2.5: the accounts this
//! device started a conversation with, replied to, or added as a contact. Only
//! their active devices are sent a write grant; a stranger whose first message
//! was never answered gets none. Only a user action writes the set; a received
//! first message makes its sender a contact, never a correspondent. Every one of
//! those actions goes through one function (`stored_contacts/accept.rs`), which
//! refuses an account marked changed. Kept by `pigeon_store::correspondents`,
//! read by one enumeration (`grantees.rs`). What the contact list says of an
//! accepted contact besides its names is read here too ([`AcceptedContact`]).

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    correspondents::{self, AcceptedBy},
    heard_from,
};

use crate::identifiers::AccountId as SdkAccountId;
use crate::{error::SdkError, profile::Profile};

/// What the profile file says of an accepted contact for the contact list alone. No rule reads it.
/// It says who wrote to the user, so it has no `Debug`, `Display` or `Serialize`.
#[derive(Clone, Copy)]
pub(crate) struct AcceptedContact {
    /// What the user did when the account was accepted on this device.
    pub(crate) by: AcceptedBy,
    /// Whether a text of it was stored in the chat on this device since then.
    pub(crate) heard_from: bool,
}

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

    /// How `account` was accepted and whether a text of it was stored here, or `None` for an
    /// account that is no accepted correspondent. Two reads by name, no signature check.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `CorrespondentMalformed`, `HeardFromMalformed`, `Sqlite`.
    pub(crate) fn accepted_contact(
        &self,
        account: &AccountId,
    ) -> Result<Option<AcceptedContact>, SdkError> {
        let Some(by) = correspondents::accepted_by(&self.database, account)? else {
            return Ok(None);
        };
        let heard_from = heard_from::contains(&self.database, account)?;
        Ok(Some(AcceptedContact { by, heard_from }))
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
