// SPDX-License-Identifier: AGPL-3.0-only
//! The staging database of a new profile (spec section 3.15.7, "Order"): the
//! records a new profile holds from its first moment are written into it before
//! it is renamed onto the database path, by the one staged creation
//! (`key_protection::create_staged`).

use pigeon_crypto::{device::DeviceId, local_protection::RootKey, seed::Seed};
use pigeon_store::{database::Database, error::StoreError};

use crate::profile::{
    devices::{device_id, recovery_mark},
    stored_seed,
};

/// Writes the records a new profile holds from its first moment into its
/// staging database (the binding and the seed in one transaction,
/// `stored_seed::bind_with_seed`): the device id, the recovery mark when a
/// recovery makes the profile (`by_recovery`), and the account binding with the
/// sealed seed. The rename of the staging database comes only after them, so a
/// crash at any point leaves either no database file at the path or one that
/// holds the record: a profile without it is damaged and is refused at open
/// (`ProfileError::RecordMissing`), and a device that is not the first never
/// reopens as device 1.
///
/// # Errors
/// [`StoreError`] of a record that cannot be written.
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
