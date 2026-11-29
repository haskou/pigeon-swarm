// SPDX-License-Identifier: AGPL-3.0-only
//! Why the static prekey step stopped. No variant carries a key, a seed or a
//! private prekey; `Display` names this level only.

use pigeon_store::error::StoreError;

use crate::{error::SdkError, profile::ProfileError};

/// Why the static prekey step of an open stopped (spec 3.2.1 rows P1 to P5).
/// The receiver logs it and goes on; the next open tries again.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RotationError {
    /// The record `prekeys.rotation.v1` is not exactly what the step writes, or
    /// its bundle is not the own bundle of the current pair at or below the
    /// signed counter.
    #[error("the record of the last prekey rotation is damaged")]
    RecordMalformed,
    /// A retired pair is held and no record of the rotation that retired it is.
    #[error("a retired prekey pair is held without the record of its rotation")]
    RecordMissing,
    /// The seed, the publication records or the signed counter could not be
    /// read or written.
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
