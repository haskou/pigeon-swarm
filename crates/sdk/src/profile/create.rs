// SPDX-License-Identifier: AGPL-3.0-only
//! Creating the key file and the database of a new profile (spec section 3.3,
//! ADR 0002, ADR 0008): the first half of [`Profile::open_or_create`](super::Profile).
//! The key file is written at the tier of the first-run selection
//! (`key_protection`, ADR 0008 section 2.10): T1 through the attempt list and the OS
//! credential store when it answers, else T2.
//!
//! The order under the profile lock (spec section 3.15.7, "Order"): the staging
//! database is built and closed, then the key file is written beside it, then the
//! staging database is renamed onto the database path. All of it, and the undoing
//! of a failure, is the one staged creation
//! ([`super::key_protection::create_staged`]). A key file is never on
//! the disk without the staging database of its creation or its database, so a
//! creation that stopped at any point leaves a path the next creation takes:
//! a key file beside its staging database is cleared before the key file is
//! read ([`super::key_protection::clear_a_leftover_key_file`]), a path with no key file
//! is taken by the steps below, and a key file whose database was moved away is
//! never taken for a leftover.

use std::path::Path;

use pigeon_crypto::{device::DeviceId, local_protection::RootKey, password::Password, seed::Seed};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{database::Database, error::StoreError, key_files::KeyFiles};

use super::{
    Environment, ProfileError,
    key_protection::{NewKeys, write_new_key_files},
};
use crate::profile::{devices::device_id, open::staging};

/// Creates a new profile: its staging database, which holds the device id from
/// its first moment (`open::staging::write_records`), then the key file beside it,
/// then the rename that makes it the database the key file opens. The key file
/// is T1 or T2 by the selection and the first-run choice of `environment` (ADR
/// 0008 section 2.3 rule 3). `lock` is the profile lock the caller holds for
/// `database_path`: the key file is created and the staging database created,
/// removed and renamed under it (spec section 3.15.7, *Order*).
///
/// A failure leaves the path as it found it, by the one undoing of the staged
/// creation ([`write_new_key_files`]): while no key file of the creation was begun
/// the staging database goes alone; once the key-file write began, a key file it
/// left is removed by the one clearing of an incomplete creation before the
/// staging database. A failed sync after the rename leaves the database at its
/// path, which the clearing refuses, and the key file beside it opens it.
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
    let device_id = device_id::of_a_new_profile(requested)?;
    // A stale staging file from an earlier crash was never a profile: it goes
    // before anything of this creation is written.
    files.remove_staging(lock)?;
    let records = |database: &Database, root_key: &RootKey| {
        staging::write_records(database, (device_id, by_recovery), (root_key, seed))
    };
    // The first bus call comes only now, after the two refusals that need no
    // store (ADR 0008 section 2.10). Of two callers that both saw no
    // profile, the one that loses gets `AlreadyExists` and writes nothing.
    let NewKeys {
        root_key,
        database_key,
    } = write_new_key_files(files, lock, (&password, seed), &records, environment)?;
    let database = Database::open(database_path, &database_key)?;
    Ok((root_key, database))
}
