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

use pigeon_platform::keystore::FactorSource;
use pigeon_store::key_files::{FileSystem, KeyFiles, ProfileRemoved};

use super::{HeldLock, Profile, ProfileError};

impl Profile {
    /// Closes this profile and removes its files through `files` and its T1
    /// item through `source`, in the order of `KeyFiles::remove_profile`, with
    /// the lock this profile holds, released after the last removal. The handle
    /// without the lock (unit tests only) removes nothing and gets
    /// `AlreadyOpen`. A failure comes before the key file went.
    pub(crate) fn remove_files(
        self,
        files: &dyn FileSystem,
        source: &dyn FactorSource,
    ) -> Result<ProfileRemoved, ProfileError> {
        let Self {
            signer,
            linking,
            device_id: _,
            account_id: _,
            database_path,
            kdf_cost,
            protection: _,
            wall_clock: _,
            timer: _,
            rotation_delay: _,
            outbox_settings: _,
            history_settings: _,
            database,
            events,
            lists_fetched: _,
            intro_answers: _,
            seen_sweep: _,
            reading_nodes: _,
            history_retention_schedule: _,
            contact_events,
            vault,
            _lock: lock,
        } = self;
        // The database is closed first: an open database file cannot be
        // removed on every platform. The lock is not released here.
        drop(database);
        drop((signer, linking, events, contact_events, vault));
        match lock {
            HeldLock::Held(mut lock) => {
                // At the cost the profile was opened at, like every other read
                // of its key files.
                let removed = KeyFiles::with_kdf_cost(&database_path, files, kdf_cost)?
                    .remove_profile(&mut lock, source)?;
                // Released only now, after the last removal.
                drop(lock);
                Ok(removed)
            }
            #[cfg(test)]
            HeldLock::Shared {} => Err(ProfileError::AlreadyOpen),
        }
    }
}
