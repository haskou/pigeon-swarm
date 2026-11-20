// SPDX-License-Identifier: AGPL-3.0-only
//! Removing the files of a profile under the lock it holds (card PS-865,
//! holder decision SL-HOLD865, findings E5 and E6).
//!
//! A profile that is given up (a recovery that could not be used,
//! `recovery::discard`) or deleted by its device (`own_exit`) closes its
//! database and then hands its own profile lock to the store's
//! `KeyFiles::remove_profile`: the database, its sidecars, the key file and
//! every locator go while the lock is still held, and the lock is released
//! only after the last removal. Before, the profile was dropped first, which
//! released the lock, and the files went afterwards: another process (the
//! desktop client and `pigeon receive` on one profile, card PS-730) could take
//! the lock in that gap, open or create the profile, and lose its files under
//! it.
//!
//! The T1 item goes with the files (card PS-963): the store asks `source`, the
//! `os-keychain` source, after the key file is gone. The two product callers,
//! `Profile::delete_this_device_profile` and `recovery::discard`, pass
//! `pigeon_platform::keystore::os_keychain_source()` inline; no public path of
//! this crate takes a source, and the tests pass a counting double to this form.

use pigeon_platform::keystore::FactorSource;
use pigeon_store::key_files::{FileSystem, KeyFiles, ProfileRemoved};

use super::{HeldLock, Profile, ProfileError};

impl Profile {
    /// Closes this profile and removes its files through `files` (the
    /// product passes `PlatformFiles`) and its T1 item through `source`, in the
    /// order of `KeyFiles::remove_profile`, with the profile lock this profile
    /// holds; the lock is released after the last removal. The lock sidecar
    /// stays. The handle without the lock, which only the build of the unit
    /// tests has (`held_lock`), removes nothing, asks `source` nothing and gets
    /// [`ProfileError::AlreadyOpen`].
    ///
    /// # Errors
    /// [`ProfileError::Store`] with the refusal or the first failure of the
    /// removal, always before the key file went (the key file stays after a
    /// failure on a database file, the locators after a failure on the key
    /// file); after the key file the outcome is a [`ProfileRemoved`].
    pub(crate) fn remove_files(
        self,
        files: &dyn FileSystem,
        source: &dyn FactorSource,
    ) -> Result<ProfileRemoved, ProfileError> {
        let Self {
            device,
            linking,
            device_id: _,
            account_id: _,
            database_path,
            kdf_cost,
            wall_clock: _,
            rotation_delay: _,
            database,
            events,
            lists_fetched: _,
            intro_answers: _,
            contact_events,
            root_key,
            _lock: lock,
        } = self;
        // The database is closed first: an open database file cannot be
        // removed on every platform. The lock is not released here.
        drop(database);
        drop((device, linking, events, contact_events, root_key));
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
