// SPDX-License-Identifier: AGPL-3.0-only
//! Removing the files of a profile under the lock it holds.
//!
//! A profile that is given up (`recovery::discard`) or deleted by its device
//! (`own_exit`) closes its database and hands its own lock to the store's
//! `KeyFiles::remove_profile`: the database, sidecars, key file and every
//! locator go while the lock is held, released after the last removal.
//! Releasing it first would let another process (the desktop client and `pigeon
//! receive` on one profile) take the lock in the gap and lose its files. The T1
//! item goes with the files, after the key file is gone. No public path takes a
//! source; the tests pass a counting double.

use std::path::Path;

use pigeon_crypto::kdf::cost::KdfCost;
use pigeon_key_protection::t1_store::T1Store;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{FileSystem, KeyFiles, ProfileRemoved};

use super::{Profile, ProfileError};

impl Profile {
    /// Closes this profile and removes its files through `files` and its T1
    /// item through `source`, in the order of `KeyFiles::remove_profile`, with
    /// the lock this profile holds, released after the last removal. The handle
    /// without the lock (unit tests only) removes nothing and gets
    /// `AlreadyOpen`. A lock that a password change poisoned removes nothing
    /// and gives `LockPoisoned`. A failure comes before the key file went.
    pub(crate) fn remove_files(
        self,
        files: &dyn FileSystem,
        source: &T1Store,
    ) -> Result<ProfileRemoved, ProfileError> {
        let Self {
            signer,
            linking,
            device_id: _,
            account_id: _,
            database_path,
            kdf_cost,
            key_store: _,
            protection: _,
            wall_clock: _,
            timer: _,
            rotation_delay: _,
            outbox_settings: _,
            history_settings: _,
            database,
            admission_in_flight: _,
            events,
            lists_fetched: _,
            intro_answers: _,
            seen_sweep: _,
            reading_nodes: _,
            empty_reads: _,
            history_retention_schedule: _,
            contact_events,
            vault,
            lock,
        } = self;
        // The database is closed first: an open database file cannot be
        // removed on every platform. The lock is not released here.
        drop(database);
        drop((signer, linking, events, contact_events, vault));
        let lock = lock
            .into_inner()
            .map_err(|_| ProfileError::LockPoisoned)?
            .into_profile_lock()?;
        // At the cost the profile was opened at, like every other read of its
        // key files.
        remove_under(lock, &database_path, kdf_cost, files, source)
    }
}

/// Removes the profile of the closed database at `database_path` under `lock`,
/// its lock, in the order of `KeyFiles::remove_profile`, and releases the lock
/// after the last removal. The one body of every removal of a profile: of an open
/// one ([`Profile::remove_files`]) and of a closed one ([`Profile::remove_in`]).
///
/// # Errors
/// `ProfileError::Store` as `KeyFiles::remove_profile`.
pub(super) fn remove_under(
    mut lock: ProfileLock,
    database_path: &Path,
    kdf_cost: KdfCost,
    files: &dyn FileSystem,
    source: &T1Store,
) -> Result<ProfileRemoved, ProfileError> {
    let key_files = KeyFiles::with_kdf_cost(database_path, files, kdf_cost)?;
    let removed = source.remove_profile(&key_files, &mut lock)?;
    // Released only now, after the last removal.
    drop(lock);
    Ok(removed)
}
