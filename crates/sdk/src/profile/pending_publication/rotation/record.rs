// SPDX-License-Identifier: AGPL-3.0-only
//! The record `prekeys.rotation.v1`: the signed bundle of the last rotation and
//! its time, kept so that every step sends the same bytes (`XEdDSA` signatures
//! are randomized; ADR 0014 section 2.6.1). Public data only.
//!
//! Layout: `u8 format (1) || u64 BE rotated_at (Unix seconds, 1 or later) ||
//! bundle`, the bundle in its canonical `DeviceBundle` wire encoding of at most
//! `MAX_DEVICE_BUNDLE_BYTES` (ADR 0014 section 2.8.1). `DeviceBundle::decode`
//! checks that length before the parse and that the bundle re-encodes to
//! exactly the stored bytes, so the record repeats neither. The strict reader
//! opens no seed: the bundle names the own account, device id and device key,
//! its version is at most the signed counter, and
//! `PrivatePrekeys::holds_current_static_bundle` of the sealed set holds for it
//! (the current pair byte for byte, under a canonical identity key that signed
//! it). Any other record is [`RotationError::RecordMalformed`], never "no
//! record".

use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_proto::directory::DeviceBundle;

use super::RotationError;

/// The name of the record in the database.
pub(crate) const RECORD_NAME: &str = "prekeys.rotation.v1";

/// The layout version byte.
const FORMAT: u8 = 1;

/// The format byte and the `u64` of the rotation time.
const HEADER_BYTES: usize = 9;

/// What the bundle of a kept record must name besides the current pair of the
/// sealed set: the own account, device and device key and the signed counter.
/// Public data.
#[derive(Clone, Copy, Debug)]
pub(crate) struct OwnBundle {
    /// The own account.
    pub(crate) account_id: [u8; 32],
    /// The own device id.
    pub(crate) device_id: u8,
    /// The serialized public key of the own device key.
    pub(crate) device_auth_public_key: [u8; 33],
    /// The highest bundle version signed (`publication.signed.v1`).
    pub(crate) signed_bundle_version: u64,
}

/// The signed bundle of the last rotation and the Unix second it was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RotationRecord {
    rotated_at: u64,
    bundle: DeviceBundle,
}

impl RotationRecord {
    /// The record of a rotation at `rotated_at` (Unix seconds) that signed
    /// `bundle`.
    pub(crate) const fn new(rotated_at: u64, bundle: DeviceBundle) -> Self {
        Self { rotated_at, bundle }
    }

    /// The Unix second of the rotation.
    pub(crate) const fn rotated_at(&self) -> u64 {
        self.rotated_at
    }

    /// The signed bundle the step sends, unchanged.
    pub(crate) const fn bundle(&self) -> &DeviceBundle {
        &self.bundle
    }

    /// The record in its layout (module documentation).
    ///
    /// # Errors
    /// [`RotationError::RecordMalformed`] for a rotation time of 0 or a bundle
    /// that does not encode: a record written here is one that is read back.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, RotationError> {
        if self.rotated_at == 0 {
            return Err(RotationError::RecordMalformed);
        }
        let bundle = self
            .bundle
            .encode()
            .map_err(|_| RotationError::RecordMalformed)?;
        let mut record = Vec::with_capacity(HEADER_BYTES + bundle.len());
        record.push(FORMAT);
        record.extend_from_slice(&self.rotated_at.to_be_bytes());
        record.extend_from_slice(&bundle);
        Ok(record)
    }

    /// Reads a stored record strictly for `own` and the sealed set `prekeys`
    /// (module documentation).
    ///
    /// # Errors
    /// [`RotationError::RecordMalformed`] for any other shape.
    pub(crate) fn decode(
        record: &[u8],
        own: &OwnBundle,
        prekeys: &PrivatePrekeys,
    ) -> Result<Self, RotationError> {
        let malformed = || RotationError::RecordMalformed;
        let (header, bundle_bytes) = record
            .split_at_checked(HEADER_BYTES)
            .ok_or_else(malformed)?;
        let (&format, time) = header.split_first().ok_or_else(malformed)?;
        let rotated_at = u64::from_be_bytes(time.try_into().map_err(|_| malformed())?);
        if format != FORMAT || rotated_at == 0 {
            return Err(malformed());
        }
        // The cap before the parse and the canonical re-encode are the decoder's.
        let bundle = DeviceBundle::decode(bundle_bytes).map_err(|_| malformed())?;
        let names_own_device = bundle.account_id == own.account_id
            && bundle.device_id == own.device_id
            && bundle.device_auth_public_key == own.device_auth_public_key
            && bundle.version <= own.signed_bundle_version;
        if !names_own_device || !prekeys.holds_current_static_bundle(&bundle) {
            return Err(malformed());
        }
        Ok(Self { rotated_at, bundle })
    }
}
