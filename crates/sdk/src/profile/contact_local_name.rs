// SPDX-License-Identifier: AGPL-3.0-only
//! The local name of a held contact: a label that only this profile keeps (ADR 0011 section
//! 2.6.4, "Caps" and "Text rule").
//!
//! The rules and the row are `pigeon_store::local_names`; this module joins them to the profile
//! transaction. Nothing here signs, publishes or sends the name: it is a row of the profile file
//! and no record, request or message of any layer carries it. The delete of the contact removes
//! it in the transaction of that delete (`contact_deletion`).

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    error::StoreError,
    local_names::{self, LocalName},
};

use super::Profile;
use crate::error::SdkError;

impl Profile {
    /// Gives the held contact `account` the name `name`, replacing the one it had.
    ///
    /// # Errors
    /// [`SdkError::UnknownContact`] when the profile holds no contact for `account`; a store
    /// error for a contact record that does not read back or a store failure. Nothing is
    /// written then.
    pub(crate) fn set_contact_local_name(
        &self,
        account: &AccountId,
        name: &LocalName,
    ) -> Result<(), SdkError> {
        self.transact_with::<_, StoreError>(|transaction| {
            local_names::set_in(transaction, account, name)
        })?;
        self.name_changes.tell(account);
        Ok(())
    }

    /// Removes the local name of the held contact `account`; a contact with no name stays as it
    /// is.
    ///
    /// # Errors
    /// As [`Profile::set_contact_local_name`].
    pub(crate) fn clear_contact_local_name(&self, account: &AccountId) -> Result<(), SdkError> {
        self.transact_with::<_, StoreError>(|transaction| {
            local_names::clear_in(transaction, account)
        })?;
        self.name_changes.tell(account);
        Ok(())
    }

    /// The local name held for the contact `account`, or `None` when it has none.
    ///
    /// # Errors
    /// [`SdkError::Store`] with `LocalNameMalformed` for a row that is not what the store writes
    /// (it is never read as "no name"; a set or a clear replaces it) and a store failure.
    pub(crate) fn contact_local_name(
        &self,
        account: &AccountId,
    ) -> Result<Option<LocalName>, SdkError> {
        Ok(local_names::load(&self.database, account)?)
    }
}

#[cfg(test)]
mod tests;
