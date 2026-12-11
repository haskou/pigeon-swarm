// SPDX-License-Identifier: AGPL-3.0-only
//! Building a [`StoredContact`] from what the store holds, and the record the
//! store keeps for it: the two ends of the "verified on load" rule of
//! [`super`].

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
};
use pigeon_store::{
    contacts::{ContactRecord, SignedRecord},
    error::{ContactError, StoreError},
};

use self::checkpoint::JoinedCheckpoint;
use super::StoredContact;
use crate::error::SdkError;

mod checkpoint;
mod revoked;

impl StoredContact {
    /// Rebuilds a contact from what the store holds by verifying both records
    /// again (see the module documentation).
    ///
    /// The list is rebuilt from the newest bytes, the revoked set, the
    /// checkpoint and, when the record holds one, its reload guard
    /// (`revoked::reload`), never from the newest bytes alone: a restart admits
    /// no more than the joined list the record was written from (ADR 0011
    /// section 2.6, merge list, point 5) and keeps its floor (spec §3.10.4
    /// point 7.7).
    ///
    /// # Errors
    ///
    /// [`SdkError::PeerRecord`] when a record does not verify;
    /// [`SdkError::Store`] with `ContactMalformed` when a stored version is not
    /// the version of its record, the reload guard does not rebuild or is not
    /// what this build writes, or the rebuilt list does not carry the stored
    /// checkpoint.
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
            return Err(StoreError::Contact(ContactError::ContactMalformed).into());
        }
        let guard = guard_of(record);
        let checkpoint = JoinedCheckpoint::of_record(record)?;
        let device_list = revoked::reload(newest, record.revoked_keys(), guard, &checkpoint)?;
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
    /// records, the full revoked set of the list the contact holds and, exactly
    /// when a plain rebuild fails or differs from the rebuild with the pairs
    /// (a standby key alone makes them differ), the reload guard
    /// (`revoked::guard_pairs`), and the checkpoint of the list: its floor, its
    /// count and the `added_at` of each stored key (`checkpoint`).
    ///
    /// The record is only returned if it **reads back** and admits no more than
    /// this list: the newest bytes verified again and rebuilt from what the
    /// record stores (`revoked::ensure_rebuilds`). At the entry cap the joined
    /// list can hold more revoked keys than a newer list's own entries leave
    /// room for, and a joined list can hold live keys the newest bytes do not
    /// list the same way; the guard carries both, so the revocations of such a
    /// list are stored and its refused additions stay refused. A record that
    /// still would not read back is refused here, before anything is written,
    /// so the held record stays readable.
    ///
    /// # Errors
    ///
    /// [`SdkError::PeerRecord`] when the newest bytes do not verify or are not
    /// the list this contact was joined to; [`SdkError::Store`] with
    /// `ContactMalformed` for bytes the store cannot hold (empty, or over its
    /// cap; verified records cannot be either), for a record whose rebuild
    /// would admit more than this list, or for a set that does not fit beside
    /// the guard, or `ContactRevokedKeysFull` for a set over the cap (a
    /// verified list cannot carry one, so nothing is trimmed and nothing is
    /// written).
    pub(crate) fn to_record(&self) -> Result<ContactRecord, SdkError> {
        let newest =
            VerifiedDeviceList::verify(&self.device_list_bytes, self.identity_doc.keys(), None)?;
        let set = revoked::revoked_set(&self.device_list)?;
        let pairs = revoked::guard_pairs(&self.device_list, &newest, &set)?;
        let mut record = ContactRecord::new(
            self.identity_pq.clone(),
            SignedRecord::new(self.identity_doc.version(), self.identity_doc_bytes.clone())?,
            SignedRecord::new(self.device_list.version(), self.device_list_bytes.clone())?,
        )
        .with_revoked_keys(set)?;
        if let Some(pairs) = pairs {
            record = record.with_reload_guard(pairs.allowed().to_vec(), pairs.pinned().to_vec())?;
        }
        let guard_keys = record
            .reload_guard()
            .into_iter()
            .flat_map(|guard| guard.allowed().iter().chain(guard.pinned()));
        let keys = record.revoked_keys().iter().chain(guard_keys);
        let checkpoint = JoinedCheckpoint::of(&self.device_list, keys.map(|(_, key)| key))?;
        let record = checkpoint.written_to(record)?;
        let checkpoint = JoinedCheckpoint::of_record(&record)?;
        let guard = guard_of(&record);
        revoked::ensure_rebuilds(
            &self.device_list,
            newest,
            record.revoked_keys(),
            guard,
            &checkpoint,
        )?;
        Ok(record)
    }

    /// This contact, first seen again after the user deleted it, with the revoked keys `deleted`
    /// of its tombstone applied to its list: revocation wins over what the received list says
    /// (ADR 0011 section 2.6.7, "The re-add of a deleted account"), so a message bound to such a
    /// key finds no active holder.
    ///
    /// # Errors
    ///
    /// [`SdkError::PeerRecord`] when the keys do not fit next to the list (the contact is then
    /// refused).
    pub(crate) fn with_deleted_revocations(
        mut self,
        deleted: &[(DeviceId, DeviceAuthPublicKey)],
    ) -> Result<Self, SdkError> {
        self.device_list = revoked::with_deleted_contact_revocations(self.device_list, deleted)?;
        Ok(self)
    }

    /// The keys `held`, the contact this one replaces, holds live (active,
    /// standby or pinned) that this contact's joined list no longer holds, each
    /// under the id `held` gives it: the revocations a floor implied in the
    /// join (spec §3.10.4 point 7.2), which leave no tombstone, so the revoked
    /// set alone does not show them.
    pub(crate) fn floor_revoked_since(&self, held: &Self) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
        revoked::dropped_live(&held.device_list, &self.device_list)
    }
}

/// The reload guard that `record` stores, as the pairs the rebuild takes.
fn guard_of(record: &ContactRecord) -> Option<revoked::GuardPairs<'_>> {
    record.reload_guard().map(|guard| revoked::GuardPairs {
        allowed: guard.allowed(),
        pinned: guard.pinned(),
    })
}
