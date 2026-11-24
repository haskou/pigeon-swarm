// SPDX-License-Identifier: AGPL-3.0-only
//! The id of the device a profile holds (spec section 3.2; ADR 0025 A9).
//!
//! The first device of an account is device 1. A device that is added later
//! takes the lowest free id of the account's verified `DeviceList`
//! ([`pigeon_core::device_id::lowest_free_device_id`]) **once**, when its
//! profile is created, and the profile keeps it: one record, `device.id.v1`,
//! one byte in `1..=127`. The bundle, the private prekeys and every first
//! message of the device are bound to it, so it is never recomputed and never
//! changes.
//!
//! A profile that predates the record holds device 1, the only id there was.

use pigeon_core::account::FIRST_DEVICE_ID;
use pigeon_crypto::device::DeviceId;
#[cfg(test)]
use pigeon_crypto::seed::Seed;
use pigeon_store::database::Database;

#[cfg(test)]
use crate::profile::stored_seed;
use crate::profile::{Profile, ProfileError};

/// The name of the record in the database. The new device's draft writes the
/// same record when it activates (`new_device_draft`).
pub(crate) const RECORD_NAME: &str = "device.id.v1";

impl Profile {
    /// The id of this device in its account: 1 for the first device, otherwise
    /// the lowest free id it took when the profile was made (ADR 0025 A9).
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The account of `seed_bytes` (64 characters of `[0-9a-z]`) as this
    /// device: the device id and the registration id of the profile, so every
    /// bundle, session and first message of the account carries them. The seed
    /// must be the one of the account the profile is bound to (a caller seed
    /// never stands in for the stored one); `Profile::stored_account` needs no
    /// seed at all. Only the unit tests of this crate use it: a dependent gets
    /// [`Profile::device_account`], which holds no key out to the caller.
    ///
    /// # Errors
    /// [`crate::error::SdkError::Core`] unless the seed is canonical;
    /// [`crate::error::SdkError::Store`] with
    /// `AccountMismatch` for the seed of another account. No error holds a seed
    /// byte.
    #[cfg(test)]
    pub(crate) fn account(
        &self,
        seed_bytes: &[u8],
    ) -> Result<pigeon_core::account::Account, crate::error::SdkError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (test-only accessor): parses the seed bytes a test passes, once"
        )]
        let seed = Seed::from_provisioning(seed_bytes)
            .map_err(pigeon_core::error::CoreError::InvalidSeed)?;
        stored_seed::check_bound_to(&self.database, &seed)?;
        Ok(pigeon_core::account::Account::for_device(
            seed,
            self.device_id,
            self.device.registration_id(),
        ))
    }
}

/// The id of the first device of an account.
fn first() -> Result<DeviceId, ProfileError> {
    DeviceId::new(FIRST_DEVICE_ID).map_err(ProfileError::Crypto)
}

/// The id a new profile takes: `requested`, or the first id when it names none.
///
/// # Errors
/// [`ProfileError::Crypto`] only if the first id were out of range.
pub(in crate::profile) fn of_a_new_profile(
    requested: Option<DeviceId>,
) -> Result<DeviceId, ProfileError> {
    requested.map_or_else(first, Ok)
}

/// Reads the stored id, or `None` when the profile has no record.
fn stored(database: &Database) -> Result<Option<DeviceId>, ProfileError> {
    let Some(record) = database.get(RECORD_NAME)? else {
        return Ok(None);
    };
    let [id] = record.as_slice() else {
        return Err(ProfileError::DeviceIdMalformed);
    };
    DeviceId::new(*id)
        .map(Some)
        .map_err(|_| ProfileError::DeviceIdMalformed)
}

/// Fixes the device id of an **existing** profile: the id it holds, which
/// `requested` must equal when it names one.
///
/// A new profile gets its record from `open::staging::write_records`, so a profile without
/// the record is one that predates it and holds the first id; the record is
/// then written, so it is fixed from now on. Asking for another id than the
/// held one is an error, so a seed is never opened as a device that its profile
/// never was.
///
/// # Errors
/// [`ProfileError::DeviceIdMismatch`] when `requested` differs from the id the
/// profile holds; [`ProfileError::DeviceIdMalformed`] for a stored record that
/// is not one id; [`ProfileError::Store`] for the database.
pub(in crate::profile) fn bind_or_check(
    database: &Database,
    requested: Option<DeviceId>,
) -> Result<DeviceId, ProfileError> {
    // Two handles that race on a legacy profile still end with one id: the
    // first insert wins.
    database.put_if_absent(RECORD_NAME, &[first()?.get()])?;
    let held = stored(database)?.ok_or(ProfileError::DeviceIdMalformed)?;
    match requested {
        Some(requested) if requested != held => Err(ProfileError::DeviceIdMismatch),
        _ => Ok(held),
    }
}
