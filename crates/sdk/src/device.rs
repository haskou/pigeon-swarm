// SPDX-License-Identifier: AGPL-3.0-only
//! The account of this device, opened with the state the device keeps.
//!
//! `pigeon-core` has no storage, so it cannot read the device's
//! `registration_id` (spec §3.2) itself. This is the one place where the
//! `sdk` reads it from the [`DeviceState`] and hands it to the domain layer:
//! every bundle and session of the returned [`Account`] then carries that one
//! value.

use pigeon_core::account::Account;
use pigeon_store::device_state::DeviceState;

use crate::error::SdkError;

/// Opens the account of `seed_bytes` (64 characters of `[0-9a-z]`) as the
/// device whose state is `device`.
///
/// # Errors
/// [`SdkError::Core`] unless the seed is canonical; the error holds no seed
/// byte.
pub fn device_account(seed_bytes: &[u8], device: &DeviceState) -> Result<Account, SdkError> {
    Ok(Account::from_seed_bytes(
        seed_bytes,
        device.registration_id(),
    )?)
}
