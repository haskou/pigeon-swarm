// SPDX-License-Identifier: AGPL-3.0-only
//! The values of a `DeviceList` and its structural rules (spec §3.10.4:
//! one entry per device key, ascending by key).
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use super::DEVICE_LIST_DOMAIN;
use super::checkpoint_rule::{checkpoint_is_paired, floor_covers};
use super::error::{RecordEncodingError, RecordField};
use super::extensions::{KNOWN_DEVICE_LIST_EXTENSIONS, RecordExtras};
use super::field_checks::{check_count, check_strictly_ascending};
use super::fields::IdentityRecordFields;
use super::layout;
use super::limits::{
    ACCOUNT_ID_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, MAX_DEVICE_ENTRIES, MAX_DEVICE_ID,
};
use crate::signing_domain::{Identity, SigningDomain};

/// Whether a [`DeviceList`] entry's key is still valid or revoked for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    /// Not revoked. The key is active if it holds its device id (the larger
    /// key wins an id two entries claim; `pigeon-crypto` decides).
    Listed,
    /// Revoked for good: this key is never valid again, under any id.
    Revoked,
}

/// One entry of a [`DeviceList`]: a device authentication key, the device id
/// it was added under, and whether it is revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceEntry {
    /// The device authentication public key (checked by `pigeon-crypto`).
    pub auth_public_key: [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES],
    /// libsignal device id, `1..=127`.
    pub device_id: u8,
    /// Listed or revoked.
    pub state: DeviceState,
    /// The version of the first list that listed the key, `1..=version`; a
    /// writer copies it and never changes it (spec §3.10.4 point 7.1).
    pub added_at: u64,
}

/// `DeviceList` (spec §3.1, §3.2): every device key the account listed but
/// the tombstones its floor dropped, one entry per key in ascending key byte
/// order (spec §3.10.4 points 1 and 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceList {
    /// The account.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// Monotonic version.
    pub version: u64,
    /// The checkpoint floor: every key first listed below it that the list
    /// omits is revoked; at most `version`, 0 exactly when
    /// `compacted_count` is 0 (spec §3.10.4 point 7).
    pub floor: u64,
    /// How many tombstones the compactions of the account dropped, in all.
    pub compacted_count: u32,
    /// Strictly ascending by `auth_public_key`, at most [`MAX_DEVICE_ENTRIES`].
    pub devices: Vec<DeviceEntry>,
    /// Capabilities and extensions (spec §3.10.3); an entry carries none.
    pub extras: RecordExtras,
}

impl DeviceList {
    /// The canonical rules of the checkpoint (spec §3.10.4 point 7.1): the
    /// floor at or below the version, the floor 0 exactly when the count is 0,
    /// every `added_at` in `1..=version` and no tombstone below the floor (the
    /// floor already revokes it: a second encoding of one state); the pairing
    /// and the floor are [`checkpoint_is_paired`] and [`floor_covers`]. Pure
    /// compares, so a broken checkpoint costs no key check, hash or signature.
    fn check_checkpoint(&self) -> Result<(), RecordEncodingError> {
        if self.floor > self.version {
            return Err(RecordEncodingError::FloorAboveVersion {
                floor: self.floor,
                version: self.version,
            });
        }
        if !checkpoint_is_paired(self.floor, self.compacted_count) {
            return Err(RecordEncodingError::CheckpointMismatch {
                floor: self.floor,
                compacted_count: self.compacted_count,
            });
        }
        for entry in &self.devices {
            if entry.added_at == 0 || entry.added_at > self.version {
                return Err(RecordEncodingError::AddedAtOutOfRange {
                    added_at: entry.added_at,
                    version: self.version,
                });
            }
            if entry.state == DeviceState::Revoked && floor_covers(self.floor, entry.added_at) {
                return Err(RecordEncodingError::TombstoneBelowFloor {
                    added_at: entry.added_at,
                    floor: self.floor,
                });
            }
        }
        Ok(())
    }
}

impl IdentityRecordFields for DeviceList {
    const DOMAIN: SigningDomain<Identity> = DEVICE_LIST_DOMAIN;
    const KNOWN_EXTENSION_TYPES: &'static [u32] = KNOWN_DEVICE_LIST_EXTENSIONS;

    fn account_id(&self) -> &[u8; ACCOUNT_ID_BYTES] {
        &self.account_id
    }

    fn version(&self) -> u64 {
        self.version
    }

    fn extras(&self) -> &RecordExtras {
        &self.extras
    }

    fn validate(&self) -> Result<(), RecordEncodingError> {
        check_count(self.devices.len(), MAX_DEVICE_ENTRIES, RecordField::Devices)?;
        for entry in &self.devices {
            if entry.device_id == 0 || entry.device_id > MAX_DEVICE_ID {
                return Err(RecordEncodingError::InvalidDeviceId(u32::from(
                    entry.device_id,
                )));
            }
        }
        let keys: Vec<&[u8; DEVICE_AUTH_PUBLIC_KEY_BYTES]> = self
            .devices
            .iter()
            .map(|entry| &entry.auth_public_key)
            .collect();
        check_strictly_ascending(&keys, RecordField::Devices)?;
        self.check_checkpoint()?;
        self.extras
            .check_critical_known(Self::KNOWN_EXTENSION_TYPES)
    }

    fn signed_message(&self) -> Result<Vec<u8>, RecordEncodingError> {
        self.validate()?;
        Ok(layout::device_list(self))
    }
}
