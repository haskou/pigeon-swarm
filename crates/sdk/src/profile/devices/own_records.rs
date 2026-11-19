// SPDX-License-Identifier: AGPL-3.0-only
//! The records the profile published about itself (PS-478): the exact signed
//! `IdentityDoc` and `DeviceList` bytes, kept in the profile before the first
//! request leaves and returned, verified again, after it.
//!
//! **Never signed again.** `XEdDSA` and ML-DSA signatures are randomized, so a
//! second signature over the same version has other bytes, and every receiver
//! that holds the first copy refuses the second: another `IdentityDoc` for the
//! held version is reported as a fork
//! ([`crate::error::SdkError::PeerEquivocation`], ADR 0014 section 2.9), and
//! another `DeviceList` for it, which teaches nothing, as a list that is not
//! newer ([`crate::error::SdkError::PeerRecord`] with `NotNewer`, ADR 0011
//! section 2.6, merge list, point 6.1). Code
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
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_pq::IdentityPqPublicKey,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
};
use pigeon_store::{
    contacts::SignedRecord,
    error::{OwnRecordError, StoreError},
    own_records::{self, OwnRecords},
};

use crate::profile::{Profile, devices::own_observation::Keep};
use crate::{error::SdkError, identity::AccountCreation};

pub(in crate::profile) mod holder;
pub(in crate::profile) mod listing;
mod offered_keys;

pub(crate) use listing::{Standing, standing_of};
pub(crate) use offered_keys::ListBase;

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
/// One value for every publication of the own `DeviceList` against the same
/// node rule, spent by the one publication (`own_list::publish_own_device_list`):
/// the linking on the existing device (`MAX_PUBLISH_ATTEMPTS` of the ADR
/// text), the recovery from the seed, reconcile and the revocations. It is
/// re-exported as `recovery::MAX_LISTING_ATTEMPTS`.
pub const MAX_LISTING_ATTEMPTS: usize = 3;

/// The own `IdentityDoc` and `DeviceList` as published, verified, with the
/// exact bytes that were signed. Public data.
#[derive(Clone, Debug)]
pub struct PublishedRecords {
    identity_doc: VerifiedIdentityDoc,
    identity_doc_bytes: Vec<u8>,
    device_list: VerifiedOwnList,
    unsettled_offered_keys: Vec<DeviceAuthPublicKey>,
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
        self.device_list.list()
    }

    /// The `DeviceList`, verified, with the bytes it verified from: the form
    /// the shared publication joins (`own_list::publish_own_device_list`).
    #[must_use]
    pub const fn kept_list(&self) -> &VerifiedOwnList {
        &self.device_list
    }

    /// The `DeviceList` bytes exactly as signed and published. **Does not check
    /// that the list is settled**, so it exists for this crate's tests only: the
    /// records are handed out with
    /// [`records_to_hand_out`](Self::records_to_hand_out), which refuses while
    /// an offered key is unsettled.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn device_list_bytes(&self) -> &[u8] {
        self.device_list.bytes()
    }

    /// The `IdentityDoc` and the `DeviceList` bytes, in that order, to hand
    /// out to a peer or to publish again, **only while the list is settled**
    /// ([`is_settled`](Self::is_settled), ADR 0025 A9): while a key that a
    /// publication offered is unsettled, every holder of these bytes lists it
    /// as active, so handing them out republishes the key.
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] with `InvalidJoinState` while an offered
    /// key is unsettled; build the next list from the join with
    /// `Profile::next_list_base` instead.
    pub fn records_to_hand_out(&self) -> Result<(&[u8], &[u8]), SdkError> {
        if !self.is_settled() {
            return Err(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState));
        }
        Ok((&self.identity_doc_bytes, self.device_list.bytes()))
    }

    /// The keys this kept list lists as active whose linking is **not settled**
    /// (ADR 0025 A9, "The record of K"): a publication that offered them ended
    /// without the grants stored, so any node may hold these bytes and every
    /// holder lists the keys as active until a tombstone says otherwise.
    ///
    /// While this is not empty the kept list is **not to be handed out or
    /// published again**: that would republish a key against the rule of A9.
    /// The next list is built instead from the join of the lists with these
    /// keys revoked (`Profile::next_list_base`).
    #[must_use]
    pub fn unsettled_offered_keys(&self) -> &[DeviceAuthPublicKey] {
        &self.unsettled_offered_keys
    }

    /// Whether the kept list may be handed out as it is (no offered key is
    /// unsettled).
    #[must_use]
    pub fn is_settled(&self) -> bool {
        self.unsettled_offered_keys.is_empty()
    }

    /// Verifies both records for `account_id`. `pinned_pq` is the ML-DSA-87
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
        let device_list = VerifiedOwnList::verify(device_list_bytes.to_vec(), identity_doc.keys())
            .map_err(SdkError::OwnRecordInvalid)?;
        Ok(Self {
            identity_doc,
            identity_doc_bytes: identity_doc_bytes.to_vec(),
            device_list,
            unsettled_offered_keys: Vec::new(),
        })
    }

    /// What the store keeps: the exact bytes, with the verified versions.
    fn to_record(&self) -> Result<OwnRecords, StoreError> {
        let signed = |version: u64, bytes: &[u8]| {
            SignedRecord::new(version, bytes.to_vec())
                .map_err(|_| StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))
        };
        Ok(OwnRecords::new(
            signed(self.identity_doc.version(), &self.identity_doc_bytes)?,
            signed(self.device_list.version(), self.device_list.bytes())?,
        ))
    }

    /// Rebuilds the records from what the store holds by verifying them again.
    pub(in crate::profile) fn from_record(
        account_id: &AccountId,
        record: &OwnRecords,
    ) -> Result<Self, SdkError> {
        let verified = Self::verify(
            account_id,
            record.identity_doc().bytes(),
            record.device_list().bytes(),
            None,
        )?;
        if verified.identity_doc.version() != record.identity_doc().version()
            || verified.device_list.version() != record.device_list().version()
        {
            return Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed).into());
        }
        Ok(verified)
    }
}

impl Profile {
    /// The records this profile published about `account_id`, verified again,
    /// or `None` when it published none. These are the bytes that were signed;
    /// never sign the account's records again (see the module documentation).
    /// Hand them out only when [`PublishedRecords::is_settled`] holds: after an
    /// unsettled linking the kept list lists the offered key as active.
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
        crate::profile::stored_seed::check_bound(&self.database, account_id)?;
        let Some(record) = own_records::load(&self.database)? else {
            return Ok(None);
        };
        let mut records = PublishedRecords::from_record(account_id, &record)?;
        records.unsettled_offered_keys = self.offered_keys()?.keys().copied().collect();
        Ok(Some(records))
    }

    /// Stores the exact `identity_doc` and `device_list` bytes about to be
    /// published for `account_id`, in one compare-and-swap, **before** the
    /// first request carries them. The same bytes again are accepted; a higher
    /// version replaces the stored one; other bytes at a stored version, or a
    /// lower version, are refused, so a record is never signed twice for one
    /// version. A key of the offered keys that the new list revokes is removed
    /// from them in the same transaction (ADR 0025 A9, "The record of K").
    /// The list was signed with no intended change, so every change it
    /// carries raises its notice on a profile with a baseline (ADR 0027
    /// section 2.3); a gated operation keeps through
    /// [`Profile::keep_joined_records`], [`Profile::keep_offered_records`] or
    /// [`Profile::keep_revoking_records`].
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] when a record does not verify for the account
    /// (or carries another ML-DSA-87 key than the one already published);
    /// [`SdkError::Store`] with `AccountMismatch` for a profile of another
    /// account, `OwnRecordsNotNewer` when the records would fork or go back,
    /// `OwnRecordsChanged` when another handle wrote them in between.
    pub(crate) fn keep_published_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<(), SdkError> {
        self.keep_records(account_id, identity_doc, &Keep::Plain(device_list))
    }

    /// As [`Profile::keep_published_records`], for the first list of a new
    /// account: the same compare-and-swap also writes the baseline of the
    /// observed set with the anchor (ADR 0027 section 2.6, account creation),
    /// which raises no notice. Only account creation can pass the witness.
    ///
    /// # Errors
    /// As [`Profile::keep_published_records`]; [`SdkError::OwnRecordInvalid`]
    /// when the list does not list this device's key.
    pub(crate) fn keep_created_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
        _creation: &AccountCreation,
    ) -> Result<(), SdkError> {
        self.keep_records(account_id, identity_doc, &Keep::Creation(device_list))
    }
}

#[cfg(test)]
mod tests;
