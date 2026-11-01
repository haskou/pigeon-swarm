// SPDX-License-Identifier: AGPL-3.0-only
//! Creating the key file and the database of a new profile (spec section 3.3,
//! ADR 0002, ADR 0008): the first half of [`Profile::open_or_create`](super::Profile).

use std::path::Path;

use pigeon_crypto::{
    device::DeviceId,
    local_protection::{
        RootKey, create_password_only_with_seed, database_key::create_database_key,
    },
    password::Password,
    seed::Seed,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{
    database::Database,
    error::StoreError,
    key_files::{KeyFile, KeyFiles},
};

use super::{Environment, ProfileError, device_id};

/// Creates a new profile: key file first, then the database it opens, which
/// holds the device id from its first moment (`device_id::create_database`).
/// `lock` is the profile lock the caller holds for `database_path`: the key
/// file is created (card PS-865, finding E4) and the staging database removed
/// and renamed (card PS-866) under it.
pub(super) fn create(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    typed: &str,
    seed: &Seed,
    (requested, by_recovery): (Option<DeviceId>, bool),
    database_path: &Path,
    environment: &Environment,
) -> Result<(RootKey, Database), ProfileError> {
    // A database file without a key file cannot be opened by anyone: refuse
    // before anything is written, instead of stranding a new key file.
    if database_path.exists() {
        return Err(StoreError::DatabaseFile.into());
    }
    let password = Password::for_set(typed)?;
    let (root_key, wrapped_root_key) = environment.with(|unlock_environment| {
        create_password_only_with_seed(
            &password,
            seed,
            environment.wall_clock(),
            unlock_environment,
        )
    })?;
    let (database_key, wrapped_database_key) = create_database_key(&root_key)?;
    let key_file = KeyFile {
        root_key: wrapped_root_key,
        database_key: wrapped_database_key,
    };
    // The key file is created exclusively: of two callers that both saw no
    // profile, the one that loses gets `AlreadyExists` and writes nothing.
    files
        .create(lock, &key_file, None)
        .map_err(|error| match error {
            StoreError::AlreadyExists => ProfileError::AlreadyExists,
            other => ProfileError::from(other),
        })?;
    let database = device_id::create_database_as(
        database_path,
        &database_key,
        (requested, by_recovery),
        (&root_key, seed),
        (files, lock),
    )?;
    Ok((root_key, database))
}
