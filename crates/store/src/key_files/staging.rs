// SPDX-License-Identifier: AGPL-3.0-only
//! The staging database of a creation, `<db>.creating` (card PS-866, holder
//! decision SL-HOLD865, finding E7): the creation of a profile and the
//! activation of a new device build the database there, and one rename makes
//! it the database of the profile, so a crash never leaves a half-written
//! database at the database path.
//!
//! The removal of the staging files and the rename take the profile lock of
//! the database and refuse the lock of another database before any file
//! operation, as every change of a key file does: next to its key file the
//! staging database is the whole profile, and the rename creates the database
//! file. The removal goes through targets minted from the lock
//! (`pigeon_platform::key_files::SiblingFile::Staging` and
//! `StagingJournal`); the rename has no target form (a target names one file
//! and holds the lock alone, so two at once cannot exist), so it is made here
//! from the canonical database path of [`KeyFiles`], after the lock check.

use pigeon_platform::{key_files::SiblingFile, profile_lock::ProfileLock};

use super::KeyFiles;
use crate::error::StoreError;

/// The staging database and its rollback journal.
const STAGING_FILES: [SiblingFile; 2] = [SiblingFile::Staging, SiblingFile::StagingJournal];

impl KeyFiles<'_> {
    /// Removes the staging database and its journal (a missing file is not a
    /// failure): what a creation removes before it builds its database, and
    /// after a build that failed. The key file is not touched.
    ///
    /// # Errors
    ///
    /// [`StoreError::LockOfAnotherDatabase`] before any file operation, when
    /// `lock` is not the lock of this database; otherwise the first failure,
    /// as [`StoreError::Io`], after both files were tried.
    pub fn remove_staging(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        self.remove_staging_files(lock)
    }

    /// Renames the staging database onto the database path, in one step: the
    /// last write of a creation, after its key file. A database file that is
    /// already there is never replaced (a rename would replace it on unix): it
    /// is a profile.
    ///
    /// # Errors
    ///
    /// [`StoreError::LockOfAnotherDatabase`] before any file operation, when
    /// `lock` is not the lock of this database; [`StoreError::DatabaseFile`]
    /// with nothing renamed when a database file is there;
    /// [`StoreError::Io`] when the database path cannot be read or the rename
    /// fails (the staging database then stays where it was).
    pub fn promote_staging(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        self.refuse_a_database_file()?;
        std::fs::rename(self.sibling(SiblingFile::Staging), &self.database)?;
        Ok(())
    }

    /// The staging files, each tried; the first failure is returned after the
    /// last attempt. The caller has refused the lock of another database.
    pub(super) fn remove_staging_files(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        let mut first_failure = None;
        for file in STAGING_FILES {
            if let Err(failure) = self.files.remove(lock.sibling_target(file)) {
                first_failure.get_or_insert(failure);
            }
        }
        first_failure.map_or(Ok(()), |failure| Err(failure.into()))
    }

    /// [`StoreError::DatabaseFile`] when a regular file is at the database
    /// path, read through the port; [`StoreError::Io`] when the path cannot
    /// be read (never taken for a free path).
    pub(super) fn refuse_a_database_file(&self) -> Result<(), StoreError> {
        if self.files.is_regular_file(&self.database)? {
            Err(StoreError::DatabaseFile)
        } else {
            Ok(())
        }
    }
}
