// SPDX-License-Identifier: AGPL-3.0-only
//! Signing a `DeviceList` for a given join of lists, adding nothing (ADR 0025
//! section 2.8.4, the recovery paragraph, point 2: "the lists of these cases
//! are the join itself, signed again; nothing is added").
//!
//! `pigeon_core::recovery::recovery_device_list` adds the device's entry with
//! `DeviceSet::add`, which refuses a key that is already listed, so the lists
//! of the finishing and the giving up need this signer of a given join. It
//! belongs next to that function in `pigeon-core`; it lives here until a card
//! with `crates/core` in its paths moves it (follow-up of PS-733). The merge
//! of an owner device that reconciles its list (`DeviceIdentity::reconcile_device_list`,
//! PS-593) signs through it as well.

use pigeon_core::account::Account;
use pigeon_crypto::{
    error::RecordError,
    identity_records::{RecordSigner, device_list::DeviceSet},
};

use crate::error::SdkError;

/// Signs `devices`, the join the caller decided, as `DeviceList` one above
/// `version_floor`, and returns the bytes and the version. Every call signs
/// afresh, so a caller keeps the bytes it publishes and does not call this
/// again for one version.
///
/// # Errors
/// [`SdkError::OwnRecordInvalid`] with `VersionExhausted` when `version_floor`
/// is `u64::MAX`, and the errors of the signer; [`SdkError::Core`] when a key
/// cannot be derived.
pub(crate) fn sign_join(
    account: &Account,
    devices: &DeviceSet,
    version_floor: u64,
) -> Result<(Vec<u8>, u64), SdkError> {
    let version = version_floor
        .checked_add(1)
        .ok_or(SdkError::OwnRecordInvalid(RecordError::VersionExhausted))?;
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq).map_err(SdkError::OwnRecordInvalid)?;
    let bytes = signer
        .device_list(version, devices)
        .map_err(SdkError::OwnRecordInvalid)?;
    Ok((bytes, version))
}
