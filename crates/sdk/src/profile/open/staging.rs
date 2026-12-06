// SPDX-License-Identifier: AGPL-3.0-only
//! The staging database of a new profile (spec section 3.15.7, "Order"): its
//! first records are written before it is renamed onto the database path, by
//! `key_protection::create_staged`.

use pigeon_crypto::{device::DeviceId, local_protection::RootKey, seed::Seed};
use pigeon_store::{database::Database, error::StoreError};

use crate::profile::{
    devices::{device_id, recovery_mark},
    stored_seed,
};

/// What makes a new profile: the first open at a path, or a recovery (only a
/// recovery writes the recovery mark).
#[derive(Clone, Copy)]
pub(in crate::profile) enum CreatedBy {
    /// An open that found no profile and may create one.
    Open,
    /// The recovery of an account on this device.
    Recovery,
}

/// The device a staging database is written for: its id and what makes it.
#[derive(Clone, Copy)]
pub(in crate::profile) struct StagedDevice {
    /// The device id written as the device's record.
    pub(in crate::profile) device_id: DeviceId,
    /// What makes the profile.
    pub(in crate::profile) created_by: CreatedBy,
}

/// Writes the device id, the recovery mark when a recovery makes the profile,
/// and the account binding with the sealed seed into the staging database, in
/// one transaction. The rename comes after, so a crash leaves no database at
/// the path or one that holds them; a device that is not the first never
/// reopens as device 1.
pub(in crate::profile) fn write_records(
    database: &Database,
    device: StagedDevice,
    root_key: &RootKey,
    seed: &Seed,
) -> Result<(), StoreError> {
    database.put(device_id::RECORD_NAME, &[device.device_id.get()])?;
    match device.created_by {
        CreatedBy::Recovery => recovery_mark::write(database)?,
        CreatedBy::Open => {}
    }
    stored_seed::bind_with_seed(database, root_key, seed)
}
