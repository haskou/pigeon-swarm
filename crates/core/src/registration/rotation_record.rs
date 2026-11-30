// SPDX-License-Identifier: AGPL-3.0-only
//! The record `prekeys.rotation.v1`: the signed bundle of the last static
//! prekey rotation and its time, kept so that every step sends the same bytes
//! (`XEdDSA` signatures are randomized; ADR 0014 section 2.6.1). Public data
//! only.
//!
//! Layout: `u8 format (1) || u64 BE rotated_at (Unix seconds, 1 or later) ||
//! bundle`, the bundle in its canonical `DeviceBundle` wire encoding of at most
//! `MAX_DEVICE_BUNDLE_BYTES` (ADR 0014 section 2.8.1). `DeviceBundle::decode`
//! checks that length before the parse and that the bundle re-encodes to
//! exactly the stored bytes, so the record repeats neither. The strict reader
//! opens no seed: the bundle names the own account, device id and device key,
//! its version is at most the signed counter ([`OwnBundle::names`]), and
//! `PrivatePrekeys::holds_current_static_bundle` of the sealed set holds for it
//! (the current pair byte for byte, under a canonical identity key that signed
//! it). Any other record is a [`RotationRecordError`], never "no record".

use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_proto::directory::DeviceBundle;

use crate::record::{LayoutError, RecordReader, RecordWriter};

/// The layout version byte.
const FORMAT: u8 = 1;

/// Why a rotation record is not what the step writes. No variant carries record
/// bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RotationRecordError {
    /// The record breaks the fixed layout (format byte or length).
    #[error("the rotation record breaks its layout")]
    Layout(#[from] LayoutError),
    /// The rotation time is 0, which no rotation has.
    #[error("the rotation record holds the time 0")]
    ZeroRotationTime,
    /// The bundle does not encode, or is over its cap, or not canonical.
    #[error("the rotation record holds a bundle that is not canonical")]
    Bundle,
    /// The bundle does not name the own account, device and device key, or its
    /// version is above the signed counter.
    #[error("the rotation record holds a bundle that is not the own bundle")]
    NotOwnBundle,
    /// The bundle is not the current pair of the sealed set.
    #[error("the rotation record holds a bundle that is not the current pair")]
    NotCurrentPair,
}

/// What the bundle of a kept record must name besides the current pair of the
/// sealed set: the own account, device and device key and the signed counter.
/// Public data.
#[derive(Clone, Copy, Debug)]
pub struct OwnBundle {
    /// The own account.
    pub account_id: [u8; 32],
    /// The own device id.
    pub device_id: u8,
    /// The serialized public key of the own device key.
    pub device_auth_public_key: [u8; 33],
    /// The highest bundle version signed (`publication.signed.v1`).
    pub signed_bundle_version: u64,
}

impl OwnBundle {
    /// Whether `bundle` is of the own account, device id and device key, at a
    /// version this device has signed.
    #[must_use]
    pub fn names(&self, bundle: &DeviceBundle) -> bool {
        bundle.account_id == self.account_id
            && bundle.device_id == self.device_id
            && bundle.device_auth_public_key == self.device_auth_public_key
            && bundle.version <= self.signed_bundle_version
    }
}

/// The signed bundle of the last rotation and the Unix second it was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationRecord {
    rotated_at: u64,
    bundle: DeviceBundle,
}

impl RotationRecord {
    /// The record of a rotation at `rotated_at` (Unix seconds) that signed
    /// `bundle`.
    #[must_use]
    pub const fn new(rotated_at: u64, bundle: DeviceBundle) -> Self {
        Self { rotated_at, bundle }
    }

    /// The Unix second of the rotation.
    #[must_use]
    pub const fn rotated_at(&self) -> u64 {
        self.rotated_at
    }

    /// The signed bundle the step sends, unchanged.
    #[must_use]
    pub const fn bundle(&self) -> &DeviceBundle {
        &self.bundle
    }

    /// The record in its layout (module documentation).
    ///
    /// # Errors
    /// [`RotationRecordError::ZeroRotationTime`] for a rotation time
    /// of 0 and [`RotationRecordError::Bundle`] for a bundle that does not
    /// encode: a record written here is one that is read back.
    pub fn encode(&self) -> Result<Vec<u8>, RotationRecordError> {
        if self.rotated_at == 0 {
            return Err(RotationRecordError::ZeroRotationTime);
        }
        let bundle = self
            .bundle
            .encode()
            .map_err(|_| RotationRecordError::Bundle)?;
        let mut record = RecordWriter::new(FORMAT);
        record.put_u64(self.rotated_at);
        record.put(&bundle);
        Ok(record.finish())
    }

    /// Reads a stored record strictly for `own` and the sealed set `prekeys`
    /// (module documentation). The checks run in the order of the layout, the
    /// rotation time, the canonical bundle, the own device, then the current
    /// pair.
    ///
    /// # Errors
    /// [`RotationRecordError`] for any other shape.
    pub fn decode(
        record: &[u8],
        own: &OwnBundle,
        prekeys: &PrivatePrekeys,
    ) -> Result<Self, RotationRecordError> {
        let mut reader = RecordReader::open(record, FORMAT)?;
        let rotated_at = reader.u64()?;
        if rotated_at == 0 {
            return Err(RotationRecordError::ZeroRotationTime);
        }
        // The cap before the parse and the canonical re-encode are the
        // decoder's.
        let bundle =
            DeviceBundle::decode(reader.rest()).map_err(|_| RotationRecordError::Bundle)?;
        if !own.names(&bundle) {
            return Err(RotationRecordError::NotOwnBundle);
        }
        if !prekeys.holds_current_static_bundle(&bundle) {
            return Err(RotationRecordError::NotCurrentPair);
        }
        Ok(Self { rotated_at, bundle })
    }
}

#[cfg(test)]
mod tests;
