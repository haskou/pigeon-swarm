// SPDX-License-Identifier: AGPL-3.0-only
//! The stored form of one device key: its entry, and the conversion to and
//! from the `DeviceList` record's entries (for one key, and for a whole set).
//!
//! **Why reusing an id is safe** (decision S2, ADR 0011 section 2.6, the
//! module documentation of `device_list` points here): libsignal finds a
//! session by (name, device id) and, on send, checks only the remote identity
//! key, which every device of an account shares (`message_encrypt`,
//! `rust/protocol/src/session_management.rs` at `b2a5c30`). A device-bound
//! session is opened with a `RemoteDevice`, whose libsignal address name
//! includes a hash of the device key, so a session opened with the revoked
//! holder of an id is never found for the new holder.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::{DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceState};

use super::DeviceSet;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;

/// The bytes of a device key, the order of the list.
pub(super) type KeyBytes = [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES];

/// One key's entry: the id it was added under and its tombstone flag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Entry {
    pub(super) key: DeviceAuthPublicKey,
    pub(super) device_id: DeviceId,
    pub(super) revoked: bool,
}

impl Entry {
    /// The record entry of this key.
    pub(super) fn to_record(self) -> DeviceEntry {
        DeviceEntry {
            auth_public_key: self.key.serialize(),
            device_id: self.device_id.get(),
            state: if self.revoked {
                DeviceState::Revoked
            } else {
                DeviceState::Listed
            },
        }
    }

    /// The entry of a decoded record entry, with its key and id validated.
    pub(super) fn from_record(record: &DeviceEntry) -> Result<Self, RecordError> {
        let key = DeviceAuthPublicKey::from_serialized(&record.auth_public_key)
            .map_err(|_| RecordError::InvalidKey)?;
        let device_id = DeviceId::new(record.device_id).map_err(|_| RecordError::InvalidKey)?;
        Ok(Self {
            key,
            device_id,
            revoked: record.state == DeviceState::Revoked,
        })
    }
}

impl DeviceSet {
    /// The record entries, in ascending key order (the order the layout needs).
    pub(in crate::identity_records) fn entries(&self) -> Vec<DeviceEntry> {
        self.0.values().copied().map(Entry::to_record).collect()
    }

    /// The set of decoded entries, with every key validated (ADR 0001 section
    /// 2.9 point 4: device keys get the identity key's canonical-form check).
    pub(in crate::identity_records) fn from_entries(
        entries: &[DeviceEntry],
    ) -> Result<Self, RecordError> {
        let mut set = BTreeMap::new();
        for record in entries {
            let entry = Entry::from_record(record)?;
            set.insert(entry.key.serialize(), entry);
        }
        Ok(Self(set))
    }
}
