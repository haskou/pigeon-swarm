// SPDX-License-Identifier: AGPL-3.0-only
//! The stored rows a contact list is made of (ADR 0028 section 2.9), each read once for one read
//! of the list: the accepted correspondents with their contact records, one of them by its
//! account, and the small rows of a contact. The small rows are asked for only where a row of that
//! name is stored ([`ContactRowNames`]), and each is read by the module that owns it, so a damaged
//! one gives the error it gives everywhere.
//!
//! Nothing here checks a signature: what is shown of a signed record is verified by the messenger.

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    contacts::{self, ContactRow, ContactRowNames},
    correspondents::{self, AcceptedBy},
    heard_from,
    local_names::LocalName,
};

use crate::{
    error::SdkError,
    profile::{ContactTrust, Profile},
};

#[cfg(test)]
pub(crate) mod read_probe;

impl Profile {
    /// The names of the small rows of every contact, for a read of the whole list. Errors:
    /// [`SdkError::Store`] for a failure of the database.
    pub(crate) fn contact_row_names(&self) -> Result<ContactRowNames, SdkError> {
        Ok(ContactRowNames::stored(&self.database)?)
    }

    /// Gives `visit` each accepted correspondent this profile holds a contact of, never its own
    /// account, ascending by the bytes of the account, with how it was accepted and its contact
    /// record. Returns how many records could not be read. The enumeration is the one of
    /// [`Profile::grantees`].
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database, and the first error of `visit`.
    pub(crate) fn visit_accepted_contacts(
        &self,
        mut visit: impl FnMut(AcceptedBy, ContactRow) -> Result<(), SdkError>,
    ) -> Result<usize, SdkError> {
        correspondents::visit_accepted_contacts(&self.database, |by, row| {
            #[cfg(test)]
            read_probe::count_contact_record();
            if row.account_id() == self.account_id() {
                return Ok(());
            }
            visit(by, row)
        })
    }

    /// The contact record of the accepted correspondent `account` and how it was accepted, or
    /// `None` for an account that is no accepted correspondent, whose contact record is not read
    /// then, for one with no contact record and for the own account.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `CorrespondentMalformed`, `ContactMalformed`, a failure of the
    /// database.
    pub(crate) fn accepted_contact_row(
        &self,
        account: &AccountId,
    ) -> Result<Option<(AcceptedBy, ContactRow)>, SdkError> {
        if account == self.account_id() {
            return Ok(None);
        }
        let Some(by) = correspondents::accepted_by(&self.database, account)? else {
            return Ok(None);
        };
        #[cfg(test)]
        read_probe::count_contact_record();
        Ok(contacts::contact_row(&self.database, account)?.map(|row| (by, row)))
    }

    /// Refuses the held contact `account` when a tombstone stands beside it. Errors:
    /// [`SdkError::Store`] with `ContactTombstoneMalformed`, a failure of the database.
    pub(crate) fn refuse_contact_beside_tombstone(
        &self,
        names: &ContactRowNames,
        account: &AccountId,
    ) -> Result<(), SdkError> {
        Ok(names.refuse_beside_tombstone(&self.database, account)?)
    }

    /// As [`Profile::contact_trust_crypto`], with no read when `names` holds no trust record of
    /// `account`: no record is the default state.
    pub(crate) fn listed_trust(
        &self,
        names: &ContactRowNames,
        account: &AccountId,
    ) -> Result<ContactTrust, SdkError> {
        if names.may_have_trust(account) {
            self.contact_trust_crypto(account)
        } else {
            Ok(ContactTrust::default())
        }
    }

    /// Whether a text of the contact `account` was stored here since it was accepted. Errors:
    /// [`SdkError::Store`] with `HeardFromMalformed`, a failure of the database.
    pub(crate) fn listed_heard_from(
        &self,
        names: &ContactRowNames,
        account: &AccountId,
    ) -> Result<bool, SdkError> {
        Ok(names.may_have_heard_from(account) && heard_from::contains(&self.database, account)?)
    }

    /// As [`Profile::contact_local_name`], with no read when `names` holds no local name of
    /// `account`.
    pub(crate) fn listed_local_name(
        &self,
        names: &ContactRowNames,
        account: &AccountId,
    ) -> Result<Option<LocalName>, SdkError> {
        if names.may_have_local_name(account) {
            self.contact_local_name(account)
        } else {
            Ok(None)
        }
    }
}
