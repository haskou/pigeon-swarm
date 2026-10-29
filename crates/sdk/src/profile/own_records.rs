// SPDX-License-Identifier: AGPL-3.0-only
//! The records the profile published about itself (PS-478): the exact signed
//! `IdentityDoc` and `DeviceList` bytes, kept in the profile before the first
//! request leaves and returned, verified again, after it.
//!
//! **Never signed again.** `XEdDSA` and ML-DSA signatures are randomized, so a
//! second signature over the same version has other bytes, and every receiver
//! that holds the first copy reports the second as a fork
//! ([`crate::error::SdkError::PeerEquivocation`], ADR 0014 section 2.9). Code
//! that needs the account's records to hand out (a contact card, a re-serve, a
//! republication to another node) reads them from here and never builds them
//! from the account's keys.
//!
//! The store keeps bytes and verifies nothing (`pigeon_store::own_records`);
//! this module verifies both records by the rules receivers apply
//! (`VerifiedIdentityDoc::verify`, `VerifiedDeviceList::verify`) before it
//! stores them and again whenever it reads them, and takes the versions from
//! the verified bytes, never from the stored numbers. A record that does not
//! verify is reported as [`SdkError::OwnRecordInvalid`], not as
//! [`SdkError::PeerRecord`]: the bytes are ones this device signed, so a
//! failure is local corruption or tampering, not a peer misbehaving.

use pigeon_crypto::{
    account::AccountId,
    identity_pq::IdentityPqPublicKey,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
};
use pigeon_store::{
    account_binding,
    contacts::SignedRecord,
    error::StoreError,
    own_records::{self, OwnRecords},
};

use super::Profile;
use crate::error::SdkError;

mod offered_keys;

/// How many versions of the `DeviceList` one own publication signs, and so
/// keeps here: the first list and at most two more after a `STALE` that a
/// verified served list confirms (ADR 0014 section 2.9; ADR 0025 value LV15,
/// decided by the producer on 2026-10-29, not derived; revisit with the client
/// request timeout). Each confirmed `STALE` means another device of the
/// account published in between; three in a row is an account that changes
/// faster than a person links or recovers, and the bound caps the work a node
/// can cause with `STALE` answers (one signature, one kept record, one request
/// and one verified fetch per round).
///
/// One value for both loops that publish the own `DeviceList` against the same
/// node rule: the linking on the existing device (`MAX_PUBLISH_ATTEMPTS` of
/// the ADR text) and the recovery from the seed. It is re-exported as
/// `recovery::MAX_LISTING_ATTEMPTS`.
pub const MAX_LISTING_ATTEMPTS: usize = 3;

/// The own `IdentityDoc` and `DeviceList` as published, verified, with the
/// exact bytes that were signed. Public data.
#[derive(Clone, Debug)]
pub struct PublishedRecords {
    identity_doc: VerifiedIdentityDoc,
    identity_doc_bytes: Vec<u8>,
    device_list: VerifiedDeviceList,
    device_list_bytes: Vec<u8>,
}

impl PublishedRecords {
    /// The `IdentityDoc`, verified.
    #[must_use]
    pub const fn identity_doc(&self) -> &VerifiedIdentityDoc {
        &self.identity_doc
    }

    /// The `IdentityDoc` bytes exactly as signed and published.
    #[must_use]
    pub fn identity_doc_bytes(&self) -> &[u8] {
        &self.identity_doc_bytes
    }

    /// The `DeviceList`, verified.
    #[must_use]
    pub const fn device_list(&self) -> &VerifiedDeviceList {
        &self.device_list
    }

    /// The `DeviceList` bytes exactly as signed and published.
    #[must_use]
    pub fn device_list_bytes(&self) -> &[u8] {
        &self.device_list_bytes
    }

    /// Verifies both records for `account_id`. `pinned_pq` is the ML-DSA-65
    /// key the profile already published under, if any: a record carrying
    /// another one is refused.
    fn verify(
        account_id: &AccountId,
        identity_doc_bytes: &[u8],
        device_list_bytes: &[u8],
        pinned_pq: Option<&IdentityPqPublicKey>,
    ) -> Result<Self, SdkError> {
        let identity_doc =
            VerifiedIdentityDoc::verify(identity_doc_bytes, account_id, pinned_pq, None)
                .map_err(SdkError::OwnRecordInvalid)?;
        let device_list = VerifiedDeviceList::verify(device_list_bytes, identity_doc.keys(), None)
            .map_err(SdkError::OwnRecordInvalid)?;
        Ok(Self {
            identity_doc,
            identity_doc_bytes: identity_doc_bytes.to_vec(),
            device_list,
            device_list_bytes: device_list_bytes.to_vec(),
        })
    }

    /// What the store keeps: the exact bytes, with the verified versions.
    fn to_record(&self) -> Result<OwnRecords, StoreError> {
        let signed = |version: u64, bytes: &[u8]| {
            SignedRecord::new(version, bytes.to_vec()).map_err(|_| StoreError::OwnRecordsMalformed)
        };
        Ok(OwnRecords::new(
            signed(self.identity_doc.version(), &self.identity_doc_bytes)?,
            signed(self.device_list.version(), &self.device_list_bytes)?,
        ))
    }

    /// Rebuilds the records from what the store holds by verifying them again.
    fn from_record(account_id: &AccountId, record: &OwnRecords) -> Result<Self, SdkError> {
        let verified = Self::verify(
            account_id,
            record.identity_doc().bytes(),
            record.device_list().bytes(),
            None,
        )?;
        if verified.identity_doc.version() != record.identity_doc().version()
            || verified.device_list.version() != record.device_list().version()
        {
            return Err(StoreError::OwnRecordsMalformed.into());
        }
        Ok(verified)
    }
}

impl Profile {
    /// The records this profile published about `account_id`, verified again,
    /// or `None` when it published none. These are the bytes to hand out;
    /// never sign the account's records again (see the module documentation).
    ///
    /// # Errors
    /// [`SdkError::Store`] with `AccountMismatch` when the profile belongs to
    /// another account, `OwnRecordsMalformed` for a stored record the store
    /// cannot read or whose versions are not those of its records;
    /// [`SdkError::OwnRecordInvalid`] when a stored record no longer verifies.
    pub fn published_records(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<PublishedRecords>, SdkError> {
        account_binding::bind_or_check(&self.database, account_id)?;
        own_records::load(&self.database)?
            .map(|record| PublishedRecords::from_record(account_id, &record))
            .transpose()
    }

    /// Stores the exact `identity_doc` and `device_list` bytes about to be
    /// published for `account_id`, in one compare-and-swap, **before** the
    /// first request carries them. The same bytes again are accepted; a higher
    /// version replaces the stored one; other bytes at a stored version, or a
    /// lower version, are refused, so a record is never signed twice for one
    /// version. A key of the offered keys that the new list revokes is removed
    /// from them in the same transaction (ADR 0025 A9, "The record of K").
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] when a record does not verify for the account
    /// (or carries another ML-DSA-65 key than the one already published);
    /// [`SdkError::Store`] with `AccountMismatch` for a profile of another
    /// account, `OwnRecordsNotNewer` when the records would fork or go back,
    /// `OwnRecordsChanged` when another handle wrote them in between.
    pub(crate) fn keep_published_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<(), SdkError> {
        self.keep_records(account_id, identity_doc, device_list, None)
    }
}

#[cfg(test)]
mod tests;
