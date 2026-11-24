// SPDX-License-Identifier: AGPL-3.0-only
//! The staging database of a new profile (spec section 3.15.7, "Order"): the
//! records a new profile holds from its first moment are written into it before
//! it is renamed onto the database path.

#[cfg(test)]
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_crypto::{device::DeviceId, local_protection::RootKey, seed::Seed};
#[cfg(test)]
use pigeon_platform::profile_lock::ProfileLock;
#[cfg(test)]
use pigeon_store::key_files::{KeyFiles, PlatformFiles};
use pigeon_store::{database::Database, error::StoreError};
#[cfg(test)]
use std::path::Path;

#[cfg(test)]
use crate::profile::ProfileError;
use crate::profile::{
    devices::{device_id, recovery_mark},
    stored_seed,
};

/// Creates a database file **with its device id, its account binding and its
/// sealed seed already in it**, as a new profile's creation builds it, but with
/// no key file beside it: the scene of the tests of the records and the rename.
/// The file is built under the staging name, the records are written
/// ([`write_records`]), and only then is the file renamed (atomically) to
/// `path`. A stale staging file from an earlier crash is replaced. The staging
/// database is created, removed and renamed only through the store, under the
/// profile lock of `path`, which names it `SiblingFile::Staging`.
///
/// # Errors
/// [`ProfileError::Store`] for the database, the record or the rename; the
/// staging file is removed again on failure.
#[cfg(test)]
pub(in crate::profile) fn create_database(
    path: &Path,
    key: &DatabaseKey,
    requested: Option<DeviceId>,
    account: (&RootKey, &Seed),
) -> Result<Database, ProfileError> {
    let crate::profile::held_lock::HeldLock::Held(mut lock) =
        crate::profile::error::take_the_lock(path)?
    else {
        return Err(ProfileError::AlreadyOpen);
    };
    let files = KeyFiles::with_kdf_cost(
        path,
        &PlatformFiles,
        crate::profile::environment::kdf_cost_of_this_build(),
    )?;
    create_database_as(path, key, (requested, false), account, (&files, &mut lock))
}

/// As [`create_database`]; `by_recovery` also writes the recovery mark.
/// `account` is the root key and the seed it seals; `files` and `lock` are the
/// key files of `path` and the profile lock the caller holds for it. The rename
/// is the store's durable promotion: a failed sync after it is an error.
///
/// # Errors
/// As [`create_database`], and [`KeyFileError::LockOfAnotherDatabase`](pigeon_store::error::KeyFileError::LockOfAnotherDatabase) with no
/// file touched when `lock` is not the lock of `path`.
#[cfg(test)]
pub(in crate::profile) fn create_database_as(
    path: &Path,
    key: &DatabaseKey,
    (requested, by_recovery): (Option<DeviceId>, bool),
    account: (&RootKey, &Seed),
    (files, lock): (&KeyFiles<'_>, &mut ProfileLock),
) -> Result<Database, ProfileError> {
    files.remove_staging(lock)?;
    let device_id = device_id::of_a_new_profile(requested)?;
    let built = files
        .create_staging_database(lock, key)
        .and_then(|database| write_records(&database, (device_id, by_recovery), account))
        .and_then(|()| files.promote_staging(lock));
    if let Err(error) = built {
        // The staging file holds nothing a retry needs.
        let _ = files.remove_staging(lock);
        return Err(error.into());
    }
    Ok(Database::open(path, key)?)
}

/// Writes the records a new profile holds from its first moment into its
/// staging database (the binding and the seed in one transaction,
/// `stored_seed::bind_with_seed`): the device id, the recovery mark when a
/// recovery makes the profile (`by_recovery`), and the account binding with the
/// sealed seed. The rename of the staging database comes only after them, so a
/// crash at any point leaves either no database file at the path or one that
/// holds the record: a profile without the record is only ever a true legacy
/// one, and a device that is not the first never reopens as device 1.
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
