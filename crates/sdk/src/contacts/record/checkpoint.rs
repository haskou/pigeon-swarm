// SPDX-License-Identifier: AGPL-3.0-only
//! The checkpoint a contact record holds of its joined list (spec §3.10.4
//! points 7.1 and 7.7, row D22): the floor, the compacted count and the
//! `added_at` of every key the record stores beside the newest list, so a
//! restart keeps a floor learned from a stale list and a later floor can drop
//! a key the record holds.
//!
//! `to_record` takes the values from the joined list ([`JoinedCheckpoint::of`]);
//! a load reads them from the record ([`JoinedCheckpoint::of_record`]), hands
//! them to the rebuild and refuses a rebuilt list that does not carry exactly
//! them ([`JoinedCheckpoint::is_carried_by`]): one state, one encoding.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{VerifiedDeviceList, reload::StoredCheckpoint},
};
use pigeon_store::{
    contacts::{ContactRecord, KeyAddedAt},
    error::{ContactError, StoreError},
};

use crate::error::SdkError;

/// The floor, the compacted count and the `added_at` of each stored key of a
/// joined list. Public data.
pub(super) struct JoinedCheckpoint {
    floor: u64,
    compacted_count: u32,
    added_at: Vec<KeyAddedAt>,
}

impl JoinedCheckpoint {
    /// The checkpoint of `joined` for the stored `keys`: its floor, its count
    /// and the `added_at` it gives each key.
    ///
    /// # Errors
    ///
    /// `ContactMalformed` for a key `joined` does not hold, which a key taken
    /// from `joined` never is.
    pub(super) fn of<'keys>(
        joined: &VerifiedDeviceList,
        keys: impl IntoIterator<Item = &'keys DeviceAuthPublicKey>,
    ) -> Result<Self, SdkError> {
        let devices = joined.devices();
        let added_at = keys
            .into_iter()
            .map(|key| {
                devices
                    .added_at(key)
                    .map(|at| (*key, at))
                    .ok_or_else(malformed)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            floor: devices.floor(),
            compacted_count: devices.compacted_count(),
            added_at,
        })
    }

    /// The checkpoint `record` holds for its revoked keys and its reload
    /// pairs.
    ///
    /// # Errors
    ///
    /// `ContactMalformed` for a held key without an `added_at`, which the
    /// store never decodes.
    pub(super) fn of_record(record: &ContactRecord) -> Result<Self, SdkError> {
        let pairs = record
            .reload_guard()
            .into_iter()
            .flat_map(|guard| guard.allowed().iter().chain(guard.pinned()));
        let added_at = record
            .revoked_keys()
            .iter()
            .chain(pairs)
            .map(|(_, key)| {
                record
                    .added_at(key)
                    .map(|at| (*key, at))
                    .ok_or_else(malformed)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            floor: record.floor(),
            compacted_count: record.compacted_count(),
            added_at,
        })
    }

    /// The checkpoint as the rebuild takes it.
    ///
    /// # Errors
    ///
    /// `ContactMalformed` for a floor of 0 with a count that is not 0 or the
    /// reverse, an `added_at` of 0 or a key with two entries; the store refuses
    /// each, and a verified list never holds one.
    pub(super) fn stored(&self) -> Result<StoredCheckpoint, SdkError> {
        StoredCheckpoint::new(self.floor, self.compacted_count, &self.added_at)
            .map_err(|_| malformed())
    }

    /// Whether `rebuilt` carries this checkpoint exactly: the same floor and
    /// count, and the same `added_at` for every stored key.
    pub(super) fn is_carried_by(&self, rebuilt: &VerifiedDeviceList) -> bool {
        let devices = rebuilt.devices();
        devices.floor() == self.floor
            && devices.compacted_count() == self.compacted_count
            && self
                .added_at
                .iter()
                .all(|(key, at)| devices.added_at(key) == Some(*at))
    }

    /// Writes this checkpoint into `record`, which holds the revoked keys and
    /// the reload guard it was taken for.
    ///
    /// # Errors
    ///
    /// `ContactMalformed` when the checkpoint does not fit the record (spec
    /// §3.10.4 point 7.1, held state).
    pub(super) fn written_to(self, record: ContactRecord) -> Result<ContactRecord, SdkError> {
        Ok(record.with_checkpoint(self.floor, self.compacted_count, self.added_at)?)
    }
}

fn malformed() -> SdkError {
    StoreError::Contact(ContactError::ContactMalformed).into()
}

#[cfg(test)]
mod tests;
