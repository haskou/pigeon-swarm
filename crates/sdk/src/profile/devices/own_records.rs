// SPDX-License-Identifier: AGPL-3.0-only
//! The records the profile published about itself: the exact signed
//! `IdentityDoc` and `DeviceList` bytes, kept before the first request leaves
//! and returned, verified again, after it.
//!
//! `XEdDSA` and ML-DSA signatures are randomized, so a second signature over a
//! version has other bytes and every receiver that holds the first copy refuses
//! it: another `IdentityDoc` is a fork
//! ([`crate::error::SdkError::PeerEquivocation`], ADR 0014 section 2.9) and
//! another `DeviceList` is not newer ([`crate::error::SdkError::PeerRecord`],
//! ADR 0011 section 2.6 point 6.1). Code that hands out the account's records
//! reads them from here, never builds them. The store keeps bytes and verifies
//! nothing (`pigeon_store::own_records`); this module verifies both records by
//! the rules receivers apply before it stores them and whenever it reads them,
//! taking versions from the verified bytes. A failure is
//! [`SdkError::OwnRecordInvalid`], not `PeerRecord`: local corruption.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_core::own_list::VerifiedOwnList as CoreVerifiedOwnList;
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_pq::IdentityPqPublicKey,
    identity_records::{
        device_list::{
            VerifiedDeviceList,
            observation::intended::{IntendedDeviceList, KeptDeviceList},
        },
        identity_doc::{VerifiedIdentityDoc, account_of_doc},
    },
};
use pigeon_store::{
    contacts::SignedRecord,
    database::Transaction,
    error::StoreError,
    own_records::{self, OwnRecords, malformed},
};

use crate::identifiers::{
    VerifiedDeviceList as SdkVerifiedDeviceList, VerifiedIdentityDoc as SdkVerifiedIdentityDoc,
};
use crate::profile::{Profile, devices::own_observation::ByteKeep};
use crate::{
    error::{RecordCause, SdkError},
    identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey,
    identity::AccountCreation,
    verified_own_list::VerifiedOwnList,
};

pub(in crate::profile) mod holder;
pub(in crate::profile) mod listing;
mod newer_doc;
mod offered_keys;

pub(crate) use offered_keys::ListBase;

/// How many versions of the `DeviceList` one own publication signs: the first
/// and at most two after a `STALE` that a verified list confirms (ADR 0014
/// section 2.9; ADR 0025 value LV15). The bound caps the work a node can cause
/// with `STALE` answers. It is the number of units of one listing grant, so
/// `pigeon-crypto` holds it. Re-exported as `recovery::MAX_LISTING_ATTEMPTS`.
pub use pigeon_crypto::identity_records::listing_grant::MAX_LISTING_ATTEMPTS;

/// The own `IdentityDoc` and `DeviceList` as published, verified, with the
/// exact bytes that were signed. Public data.
#[derive(Clone, Debug)]
pub struct PublishedRecords {
    identity_doc: SdkVerifiedIdentityDoc,
    identity_doc_bytes: Vec<u8>,
    device_list: VerifiedOwnList,
    unsettled_offered_keys: Vec<DeviceAuthPublicKey>,
}

impl PublishedRecords {
    /// The `IdentityDoc`, verified.
    #[must_use]
    pub(crate) const fn identity_doc_crypto(&self) -> &VerifiedIdentityDoc {
        self.identity_doc.as_crypto()
    }

    /// The `IdentityDoc`, verified.
    #[must_use]
    pub const fn identity_doc(&self) -> &SdkVerifiedIdentityDoc {
        &self.identity_doc
    }

    /// The `IdentityDoc` bytes exactly as signed and published.
    #[must_use]
    pub fn identity_doc_bytes(&self) -> &[u8] {
        &self.identity_doc_bytes
    }

    /// The `DeviceList`, verified.
    #[must_use]
    pub(crate) const fn device_list_crypto(&self) -> &VerifiedDeviceList {
        self.device_list.as_core().list()
    }

    /// The `DeviceList`, verified.
    #[must_use]
    pub fn device_list(&self) -> SdkVerifiedDeviceList {
        SdkVerifiedDeviceList::from_crypto(self.device_list.as_core().list().clone())
    }

    /// The `DeviceList`, verified, with the bytes it verified from: the form
    /// the shared publication joins (`own_list::publish_own_device_list`).
    #[must_use]
    pub const fn kept_list(&self) -> &VerifiedOwnList {
        &self.device_list
    }

    /// The kept list as the lower crates hold it.
    pub(crate) const fn core_list(&self) -> &CoreVerifiedOwnList {
        self.device_list.as_core()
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

    /// The `IdentityDoc` and `DeviceList` bytes to hand out or publish again,
    /// only while the list is settled (ADR 0025 A9): an unsettled offered key
    /// is active in every holder's copy.
    ///
    /// # Errors
    /// `OwnRecordInvalid` (`InvalidJoinState`) while unsettled; use
    /// `next_list_base`.
    pub fn records_to_hand_out(&self) -> Result<(&[u8], &[u8]), SdkError> {
        if !self.is_settled() {
            return Err(SdkError::OwnRecordInvalid(RecordCause(
                RecordError::InvalidJoinState,
            )));
        }
        Ok((&self.identity_doc_bytes, self.device_list.bytes()))
    }

    /// The keys this kept list lists as active whose linking is not settled
    /// (ADR 0025 A9): any holder lists them as active until a tombstone says
    /// otherwise, so the list is not handed out again; the next one revokes
    /// them (`next_list_base`).
    #[must_use]
    pub fn unsettled_offered_keys(&self) -> Vec<SdkDeviceAuthPublicKey> {
        self.unsettled_offered_keys
            .iter()
            .copied()
            .map(SdkDeviceAuthPublicKey::from_crypto)
            .collect()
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
                .map_err(|error| SdkError::OwnRecordInvalid(RecordCause(error)))?;
        let device_list = VerifiedOwnList::verify(device_list_bytes.to_vec(), identity_doc.keys())
            .map_err(|error| SdkError::OwnRecordInvalid(RecordCause(error)))?;
        Ok(Self {
            identity_doc: SdkVerifiedIdentityDoc::from_crypto(identity_doc),
            identity_doc_bytes: identity_doc_bytes.to_vec(),
            device_list,
            unsettled_offered_keys: Vec::new(),
        })
    }

    /// What the store keeps: the exact bytes, with the verified versions.
    fn to_record(&self) -> Result<OwnRecords, StoreError> {
        let signed = |version: u64, bytes: &[u8]| {
            SignedRecord::new(version, bytes.to_vec()).map_err(|_| malformed())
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
            return Err(malformed().into());
        }
        Ok(verified)
    }
}

impl Profile {
    /// The records this profile published about `account_id`, verified again,
    /// or `None`: signed bytes, never to be signed again. Hand them out only
    /// when [`PublishedRecords::is_settled`] holds (A9).
    ///
    /// # Errors
    /// `AccountMismatch`, `OwnRecordsMalformed`, `OwnRecordInvalid`.
    pub(crate) fn published_records_crypto(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<PublishedRecords>, SdkError> {
        pigeon_store::account_binding::check_bound(&self.database, account_id)?;
        let Some(record) = own_records::load(&self.database)? else {
            return Ok(None);
        };
        let mut records = PublishedRecords::from_record(account_id, &record)?;
        records.unsettled_offered_keys = self.offered_keys()?.keys().copied().collect();
        Ok(Some(records))
    }

    /// The records this profile kept, for the account their `IdentityDoc` names (checked
    /// against the binding of the profile and verified again), or `None`: a reader that holds
    /// no seed finds the account in the records themselves.
    ///
    /// # Errors
    /// As [`Profile::published_records_crypto`]; `OwnRecordInvalid` for a document that does not
    /// decode.
    pub(crate) fn kept_own_records(&self) -> Result<Option<PublishedRecords>, SdkError> {
        let Some(record) = own_records::load(&self.database)? else {
            return Ok(None);
        };
        let account_id = account_of_doc(record.identity_doc().bytes())
            .map_err(|error| SdkError::OwnRecordInvalid(RecordCause(error)))?;
        self.published_records_crypto(&account_id)
    }

    /// The records this profile published about `account_id`, verified again,
    /// or `None`: signed bytes, never to be signed again. Hand them out only
    /// when [`PublishedRecords::is_settled`] holds (A9).
    ///
    /// # Errors
    /// `AccountMismatch`, `OwnRecordsMalformed`, `OwnRecordInvalid`.
    pub fn published_records(
        &self,
        account_id: &crate::identifiers::AccountId,
    ) -> Result<Option<PublishedRecords>, SdkError> {
        self.published_records_crypto(account_id.as_crypto())
    }

    /// Stores the exact `identity_doc` and `device_list` bytes about to be
    /// published, in one compare-and-swap, before the first request: the same
    /// bytes are accepted, a higher version replaces, anything else is refused,
    /// so a version is never signed twice. A list with no intent raises its
    /// notices (ADR 0027 section 2.3).
    pub(crate) fn keep_published_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<(), SdkError> {
        self.keep_byte_records(account_id, identity_doc, ByteKeep::Plain(device_list))
    }

    /// As [`Profile::keep_published_records`], for a list a publication of
    /// this device signed and keeps with no exemption (the later listing
    /// rounds of a recovery): returns the kept list, the only form that is
    /// published.
    pub(crate) fn keep_listed_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        signed: IntendedDeviceList,
    ) -> Result<KeptDeviceList, SdkError> {
        let kept = signed.without_exemption();
        self.keep_published_records(account_id, identity_doc, kept.bytes())?;
        Ok(kept)
    }

    /// As [`Profile::keep_published_records`], for the first list of a new
    /// account: the same compare-and-swap writes the baseline of the observed
    /// set with the anchor (ADR 0027 section 2.6), which raises no notice; only
    /// account creation passes the witness. `also` is written in the same
    /// transaction (the first publication keeps its batch and its keys with the
    /// records). Errors also: the list does not list this device's key.
    pub(crate) fn keep_created_records_with(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
        _creation: &AccountCreation,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), SdkError>,
    ) -> Result<(), SdkError> {
        self.keep_byte_records_with(
            account_id,
            identity_doc,
            ByteKeep::Creation(device_list),
            also,
        )
    }

    /// [`Profile::keep_created_records_with`] with nothing else to keep: the
    /// records alone, as a test that stands in for account creation needs them.
    #[cfg(test)]
    pub(crate) fn keep_created_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
        creation: &AccountCreation,
    ) -> Result<(), SdkError> {
        self.keep_created_records_with(account_id, identity_doc, device_list, creation, |_| Ok(()))
    }
}

#[cfg(test)]
mod tests;
