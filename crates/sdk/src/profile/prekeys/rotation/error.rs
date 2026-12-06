// SPDX-License-Identifier: AGPL-3.0-only
//! Why the static prekey step stopped. No variant carries a key, a seed or a
//! private prekey; `Display` names this level only.

use pigeon_core::registration::rotation_record::RotationRecordError;
use pigeon_store::error::StoreError;

use crate::{
    error::SdkError,
    profile::{ProfileError, StoredRecord},
};

/// Why the static prekey step of an open stopped (spec 3.2.1 rows P1 to P5).
/// The receiver logs it and goes on; the next open tries again. A record
/// `prekeys.rotation.v1` that is not exactly what the step writes is
/// [`ProfileError::StoredRecordMalformed`] (`RotationRecord`), carried by
/// [`RotationError::Profile`].
#[derive(Debug, thiserror::Error)]
pub(crate) enum RotationError {
    /// A retired pair is held and no record of the rotation that retired it is.
    #[error("a retired prekey pair is held without the record of its rotation")]
    RetiredPairWithoutRecord,
    /// The seed, the publication records or the signed counter could not be
    /// read or written, or the rotation record is damaged.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// The sealed set could not be read or written.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The device is removed, the clock gives no usable time, or the account keys
    /// or the bundle could not be made.
    #[error(transparent)]
    Sdk(#[from] SdkError),
}

impl From<RotationRecordError> for RotationError {
    /// The reason names the rule that fired, never a byte, and is not kept.
    fn from(_reason: RotationRecordError) -> Self {
        Self::Profile(StoredRecord::RotationRecord.malformed())
    }
}
