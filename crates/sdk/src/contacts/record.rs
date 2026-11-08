// SPDX-License-Identifier: AGPL-3.0-only
//! Building a [`StoredContact`] from what the store holds, and the record the
//! store keeps for it: the two ends of the "verified on load" rule of
//! [`super`].

use pigeon_crypto::{
    account::AccountId,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
};
use pigeon_store::{
    contacts::{ContactRecord, SignedRecord},
    error::StoreError,
};

use super::{StoredContact, revoked};
use crate::error::SdkError;

impl StoredContact {
    /// Rebuilds a contact from what the store holds by verifying both records
    /// again (see the module documentation).
    ///
    /// # Errors
    ///
    /// [`SdkError::PeerRecord`] when a record, or a legacy stale list, does not
    /// verify; [`SdkError::Store`] with `ContactMalformed` when a stored
    /// version is not the version of its record or a legacy stale list teaches
    /// nothing.
    pub(crate) fn from_record(
        account_id: &AccountId,
        record: &ContactRecord,
    ) -> Result<Self, SdkError> {
        let identity_pq = record.identity_pq().clone();
        let identity_doc = VerifiedIdentityDoc::verify(
            record.identity_doc().bytes(),
            account_id,
            Some(&identity_pq),
            None,
        )?;
        let newest =
            VerifiedDeviceList::verify(record.device_list().bytes(), identity_doc.keys(), None)?;
        if identity_doc.version() != record.identity_doc().version()
            || newest.version() != record.device_list().version()
        {
            return Err(StoreError::ContactMalformed.into());
        }
        let with_set = revoked::with_stored_set(newest, record.revoked_keys())?;
        let device_list = revoked::learn_legacy_lists(
            with_set,
            identity_doc.keys(),
            record.legacy_stale_device_lists(),
        )?;
        Ok(Self {
            account_id: *account_id,
            identity_pq,
            identity_doc,
            identity_doc_bytes: record.identity_doc().bytes().to_vec(),
            device_list,
            device_list_bytes: record.device_list().bytes().to_vec(),
        })
    }

    /// What the store keeps for this contact: the versions of the verified
    /// records and the full revoked set of the list the contact holds. It
    /// holds no legacy stale list, so a contact read from a format 2 record is
    /// migrated by storing this.
    ///
    /// The record is only returned if it **reads back**: the newest bytes
    /// verified again with the set applied (`revoked::ensure_rebuilds`). At the
    /// entry cap the joined list can hold more revoked keys than a newer list's
    /// own entries leave room for; such a record is refused here, before
    /// anything is written, so the held record stays readable.
    ///
    /// # Errors
    ///
    /// [`SdkError::PeerRecord`] with `DeviceListFull` when the record would not
    /// read back; [`SdkError::Store`] with `ContactMalformed` for bytes the
    /// store cannot hold (empty, or over its cap; verified records cannot be
    /// either), or `ContactRevokedKeysFull` for a set over the cap (a verified
    /// list cannot carry one, so nothing is trimmed and nothing is written).
    pub(crate) fn to_record(&self) -> Result<ContactRecord, SdkError> {
        let set = revoked::revoked_set(&self.device_list)?;
        revoked::ensure_rebuilds(&self.device_list_bytes, self.identity_doc.keys(), &set)?;
        Ok(ContactRecord::new(
            self.identity_pq.clone(),
            SignedRecord::new(self.identity_doc.version(), self.identity_doc_bytes.clone())?,
            SignedRecord::new(self.device_list.version(), self.device_list_bytes.clone())?,
        )
        .with_revoked_keys(set)?)
    }
}
