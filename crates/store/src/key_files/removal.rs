// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a whole profile from the disk (card PS-865, holder decision
//! SL-HOLD865, findings E5 and E6): the database, its `SQLite` sidecars, the
//! key file and every locator, under the profile lock of that database.
//!
//! Why the order and the lock:
//!
//! - the lock is taken as `&mut ProfileLock` and the lock of another database
//!   is refused before any file operation, as in every rewrite (`rewrite`
//!   module). The caller hands over the lock of the profile it closed, so no
//!   other process can open or create the profile between the close and the
//!   removal and lose its files under it (finding E5);
//! - the database and its sidecars go first, each tried even when another
//!   fails; the key file goes only when every one of them went, because while
//!   it is there the profile can still be opened, so a removal that stops half
//!   way never leaves a database that nothing can unlock next to a path that
//!   looks free (review SL-PS804 L3);
//! - the locators of every kind go only after the key file: a locator removed
//!   while its key file stays is key loss for tiers T0 and T1, a locator left
//!   after the key file is harmless and holds no secret (finding E6);
//! - the lock sidecar `<db>.lock` is never removed: no target can name it
//!   (`pigeon_platform::key_files::SiblingFile` has no form for it), and
//!   removing it would let
//!   two openers lock two different files of one name.

use std::io;

use pigeon_platform::key_files::SiblingFile;
use pigeon_platform::profile_lock::ProfileLock;

use super::KeyFiles;
use super::locator::KINDS_WITH_A_LOCATOR;
use crate::error::StoreError;

/// The files `SQLite` may leave next to a database.
const DATABASE_SIDECARS: [SiblingFile; 3] =
    [SiblingFile::Wal, SiblingFile::Shm, SiblingFile::Journal];

impl KeyFiles<'_> {
    /// Removes the profile of this database: the database and its sidecars,
    /// then the key file, then the locator of every kind (see the module
    /// documentation for why in that order). A missing file is not a failure.
    ///
    /// `lock` must be the lock of this database, and the database must be
    /// closed (an open database cannot be removed on every platform); the
    /// caller releases the lock only after this returns.
    ///
    /// # Errors
    ///
    /// [`StoreError::LockOfAnotherDatabase`] before any file operation, when
    /// `lock` is not the lock of this database; otherwise the first failure,
    /// as [`StoreError::Io`]: after a failure on a database file every other
    /// database file was still tried and the key file and the locators are
    /// kept; after a failure on the key file the locators are kept; after a
    /// failure on a locator the other locators were still tried.
    pub fn remove_profile(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        self.remove_database_files(lock)?;
        self.files.remove(Self::key_file_target(lock))?;
        self.remove_every_locator(lock)
    }

    /// Removes what a creation that did not finish left behind: the key file,
    /// then the locator of every kind, only when no database file (a regular
    /// file at the database path) is there, checked under `lock` (card
    /// PS-865: the key file of a new device's activation that failed,
    /// `new_device_draft`). With the database there, the key file is the one
    /// that opens it and nothing is removed; anything else at the path (a
    /// directory an activation could not rename onto) is no database.
    ///
    /// # Errors
    ///
    /// [`StoreError::LockOfAnotherDatabase`] before any file operation, when
    /// `lock` is not the lock of this database; [`StoreError::DatabaseFile`]
    /// with nothing removed when the database file is there;
    /// [`StoreError::Io`] for the first failure otherwise (the locators are
    /// kept after a failure on the key file).
    pub fn remove_incomplete_creation(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        match std::fs::metadata(&self.database) {
            Ok(metadata) if metadata.is_file() => return Err(StoreError::DatabaseFile),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.files.remove(Self::key_file_target(lock))?;
        self.remove_every_locator(lock)
    }

    /// The database and each of its sidecars, every one tried; the first
    /// failure is returned after the last attempt.
    fn remove_database_files(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        let mut first_failure = self.files.remove(lock.database_target()).err();
        for sidecar in DATABASE_SIDECARS {
            if let Err(failure) = self.files.remove(lock.sibling_target(sidecar)) {
                first_failure.get_or_insert(failure);
            }
        }
        first_failure.map_or(Ok(()), |failure| Err(failure.into()))
    }

    /// The locator of every kind that has one, every one tried; the first
    /// failure is returned after the last attempt.
    fn remove_every_locator(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        let mut first_failure = None;
        for kind in KINDS_WITH_A_LOCATOR {
            if let Err(failure) = self.files.remove(Self::locator_target(lock, kind)) {
                first_failure.get_or_insert(failure);
            }
        }
        first_failure.map_or(Ok(()), |failure| Err(failure.into()))
    }
}
