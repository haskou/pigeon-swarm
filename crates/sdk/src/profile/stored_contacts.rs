// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of the profile (PS-446): read back with their records verified,
//! and replaced by a newer accepted record in one compare-and-swap of the
//! store. The rules that decide are in [`crate::contacts`]; this module only
//! moves the records between them and the database.
//!
//! A contact stored by PS-449 (format 2: older signed lists) is migrated the
//! first time it is read, here and nowhere else: `Profile::read_contact`
//! verifies the lists and replaces the record, in one compare-and-swap, by one
//! that holds the revoked keys they taught (PS-464).

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    contacts::{self, ContactRecord},
    database::Transaction,
    error::StoreError,
};

use super::Profile;
use crate::{
    contacts::{StoredContact, accept},
    error::SdkError,
};

/// How many times an acceptance reads the contact again after another handle
/// or process wrote it in between. Each round decides again against the
/// record that won, so an older record loses at the second round at the
/// latest; three rounds are far more than two writers of one profile need.
const WRITE_ATTEMPTS: usize = 3;

/// A contact as the store holds it and as the SDK reads it back.
pub(super) struct ReadContact {
    /// The record exactly as stored (the `expected` of the next compare-and-swap).
    record: ContactRecord,
    /// The contact, both records verified again.
    pub(super) contact: StoredContact,
}

impl Profile {
    /// The contact stored for `account_id`, with both records verified again,
    /// or `None` when the profile has none. Pass [`StoredContact::pins`] to
    /// `resolve_peer`. A contact stored in the format of PS-449 is migrated
    /// first (see the module documentation).
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] when a stored record no longer verifies;
    /// [`SdkError::Store`] for a record the store cannot read, or
    /// `ContactChanged` when another handle kept rewriting a contact that
    /// needed migrating.
    pub fn contact(&self, account_id: &AccountId) -> Result<Option<StoredContact>, SdkError> {
        Ok(self.read_contact(account_id)?.map(|read| read.contact))
    }

    /// The contact stored for `account_id` with the record it was read from,
    /// migrated to revoked keys when the record holds legacy stale lists. The
    /// lists are verified by `StoredContact::from_record`, the migrated record
    /// replaces the legacy one only if the stored value is still the one read,
    /// and a lost race reads again (`WRITE_ATTEMPTS` rounds at most).
    pub(super) fn read_contact(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<ReadContact>, SdkError> {
        for _ in 0..WRITE_ATTEMPTS {
            let Some(record) = contacts::load(&self.database, account_id)? else {
                return Ok(None);
            };
            let contact = StoredContact::from_record(account_id, &record)?;
            if record.legacy_stale_device_lists().is_empty() {
                return Ok(Some(ReadContact { record, contact }));
            }
            let migrated = contact.to_record()?;
            match contacts::replace(&self.database, account_id, Some(&record), &migrated) {
                Ok(()) => {
                    return Ok(Some(ReadContact {
                        record: migrated,
                        contact,
                    }));
                }
                Err(StoreError::ContactChanged) => {}
                Err(other) => return Err(other.into()),
            }
        }
        Err(StoreError::ContactChanged.into())
    }

    /// Writes `contact` over the record `read` came from (`None`: no contact
    /// was stored) in one compare-and-swap. When the stored record already is
    /// `contact` the swap rewrites the same bytes, so it still fails if another
    /// handle changed the record since it was read.
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] with `DeviceListFull` when the record would not
    /// read back; [`SdkError::Store`] with `ContactChanged` when another handle
    /// wrote the contact since it was read (nothing was written), and the other
    /// store errors of [`contacts::replace`].
    pub(super) fn store_contact(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
    ) -> Result<(), SdkError> {
        self.store_contact_with(account_id, read, contact, |_| Ok(()))
    }

    /// As [`Profile::store_contact`], in one database transaction with the
    /// writes `also` makes: the contact and those writes are stored together or
    /// not at all, and a lost compare-and-swap in either leaves neither
    /// (PS-482, ADR 0011 section 2.6, decrypt-then-bind list, step 6).
    ///
    /// # Errors
    /// As [`Profile::store_contact`], and the error of `also` (the transaction
    /// is rolled back, the contact included).
    pub(super) fn store_contact_with(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<(), SdkError> {
        let record = contact.to_record()?;
        let expected = read.map(|read| &read.record);
        Ok(self.database.transaction(|writes| {
            // Also when the contact is unchanged: replacing a record by itself
            // is how the transaction checks that the stored contact still is
            // the one read. Another handle may have stored a revocation in the
            // gap, and what `also` commits was decided against the older read.
            contacts::replace_in(writes, account_id, expected, &record)?;
            also(writes)
        })?)
    }

    /// Accepts the `IdentityDoc` and `DeviceList` bytes a node served for
    /// `account_id` and stores them as the contact's last accepted records,
    /// replacing the stored ones in one compare-and-swap.
    ///
    /// The bytes are verified here, by the rules of `resolve_peer`: an older
    /// record is refused, the same bytes again are accepted, other bytes at
    /// the stored version are an equivocation. A contact seen for the first
    /// time is pinned to the ML-DSA-65 key of its `IdentityDoc`. A
    /// `DeviceList` older than the stored one is not stored as the contact's
    /// list, but when it is signed by the account and revokes something the
    /// contact does not have revoked, the contact learns the revocation and
    /// adds the key to its revoked set, so the revocation survives a restart
    /// and a newer list that omits it (PS-449, PS-464); the contact returned
    /// keeps its newest list. Another `DeviceList` signed for the stored version (a
    /// fork) is handled the same way, with one difference: after the
    /// revocation it taught is stored, the call still returns
    /// [`SdkError::PeerEquivocation`] (ADR 0011 section 2.6, merge list, point 6.1); read
    /// the contact back with [`Profile::contact`]. A fork that teaches
    /// nothing, or a replayed one, writes nothing. Nothing is written when
    /// either record is refused, so the two never go out of step.
    /// If another handle of the profile wrote the contact in between, the
    /// contact is read again and the decision made again (three rounds at
    /// most).
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] when a record does not verify or is older than
    /// the stored one (a `DeviceList` only when it revokes nothing new);
    /// [`SdkError::PeerEquivocation`] when a record other than the stored one is
    /// signed for the stored version (also after storing what a fork taught);
    /// [`SdkError::Store`] for a stored record the store cannot read,
    /// `ContactRevokedKeysFull` when the revoked set would pass its cap
    /// (nothing is written; a verified list cannot carry that many), and
    /// `ContactChanged` when the contact kept changing under every attempt.
    pub fn accept_contact(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<StoredContact, SdkError> {
        for _ in 0..WRITE_ATTEMPTS {
            let read = self.read_contact(account_id)?;
            let held = read.as_ref().map(|read| &read.contact);
            let acceptance = accept(held, account_id, identity_doc, device_list)?;
            match self.store_contact(account_id, read.as_ref(), &acceptance.contact) {
                Ok(()) => {}
                Err(SdkError::Store(StoreError::ContactChanged)) => continue,
                Err(other) => return Err(other),
            }
            // The revocation a fork taught is stored first, then the fork is
            // reported (ADR 0011 section 2.6, merge list, point 6.1).
            return match acceptance.equivocation {
                Some(kind) => Err(SdkError::PeerEquivocation { kind }),
                None => Ok(acceptance.contact),
            };
        }
        Err(StoreError::ContactChanged.into())
    }
}

#[cfg(test)]
mod tests;
