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

use pigeon_store::key_files::{FileSystem, KeyFiles};

use super::{Profile, ProfileError};

impl Profile {
    /// Closes this profile and removes its files through `files` (the
    /// product passes `PlatformFiles`), in the order of
    /// `KeyFiles::remove_profile`, with the profile lock this profile holds;
    /// the lock is released after the last removal. The lock sidecar stays.
    ///
    /// # Errors
    /// [`ProfileError::AlreadyOpen`] with nothing removed for a handle that
    /// holds no lock (only the play of a second process in a unit test,
    /// `Profile::sharing_the_file`: another handle holds the file);
    /// [`ProfileError::Store`] with the first failure of the removal (the key
    /// file stays after a failure on a database file, the locators after a
    /// failure on the key file).
    pub(crate) fn remove_files(self, files: &dyn FileSystem) -> Result<(), ProfileError> {
        let Self {
            device,
            linking,
            device_id: _,
            account_id: _,
            database_path,
            database,
            events,
            root_key,
            _lock: lock,
        } = self;
        // The database is closed first: an open database file cannot be
        // removed on every platform. The lock is not released here.
        drop(database);
        drop((device, linking, events, root_key));
        let Some(mut lock) = lock else {
            return Err(ProfileError::AlreadyOpen);
        };
        KeyFiles::new(&database_path, files)?.remove_profile(&mut lock)?;
        // Released only now, after the last removal.
        drop(lock);
        Ok(())
    }
}
