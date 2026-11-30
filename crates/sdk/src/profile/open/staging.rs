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

/// Writes the device id, the recovery mark when a recovery makes the profile,
/// and the account binding with the sealed seed into the staging database, in
/// one transaction. The rename comes after, so a crash leaves no database at
/// the path or one that holds them; a device that is not the first never
/// reopens as device 1.
pub(in crate::profile) fn write_records(
    database: &Database,
    (device_id, by_recovery): (DeviceId, bool),
    (root_key, seed): (&RootKey, &Seed),
) -> Result<(), StoreError> {
    database.put(device_id::RECORD_NAME, &[device_id.get()])?;
    if by_recovery {
        recovery_mark::write(database)?;
    }
    stored_seed::bind_with_seed(database, root_key, seed)
}
