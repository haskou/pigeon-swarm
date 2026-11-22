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
//! `StagingJournal`). A target names one file and the rename names two, so
//! the rename goes through its own lock-bound form,
//! `pigeon_platform::key_files::StagingPromotion` (card PS-880, holder
//! decision SL-HOLD-PS880): both names come from the canonical database of
//! the lock, and the platform syncs the staging file before the rename and
//! the directory after it, so a promotion that returned is on the disk
//! (review SL-PS866 F1). This module spells no path for it.
//!
//! The staging database is also created here, by [`KeyFiles::create_staging_database`]
//! (card PS-868, SL-PS866 F2): the name comes from the canonical database path
//! and the closed [`SiblingFile`], never from a path another crate spells, so the
//! file a creation builds is the file `remove_staging` removes and
//! `promote_staging` renames. `Database::create` and `SiblingFile::suffix` are
//! banned by `clippy.toml` in every crate that could build the name again.
//!
//! The staging database is the marker of a creation (spec section 3.15.7,
//! "Lifetime"; module `incomplete_creation`): it is never created beside a key
//! file, so a key file and a staging database at one path are always a key file
//! written beside the staging database it followed.

use std::io;

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_platform::key_files::{RecordedAttempt, SiblingFile};
use pigeon_platform::profile_lock::ProfileLock;

use super::KeyFiles;
use crate::{database::Database, error::StoreError};

/// The staging database and its rollback journal.
const STAGING_FILES: [SiblingFile; 2] = [SiblingFile::Staging, SiblingFile::StagingJournal];

impl KeyFiles<'_> {
    /// Creates the staging database `<db>.creating` of this database, empty and
    /// keyed with `key`, owner-only, and returns it open: the creation of a
    /// profile and the activation of a new device write their records into it,
    /// close it, and `promote_staging` renames it onto the database path. The
    /// caller removes what an earlier attempt left first
    /// ([`KeyFiles::remove_staging`]): a staging file that is there is never
    /// reused. It is created before the key file of its creation, never beside
    /// one (module documentation).
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`](crate::error::KeyFileError::LockOfAnotherDatabase) before any file operation, when
    /// `lock` is not the lock of this database;
    /// [`KeyFileError::AlreadyExists`](crate::error::KeyFileError::AlreadyExists)
    /// with no file created when the key-file name holds an entry of any bytes,
    /// or cannot be read; [`StoreError::DatabaseFile`] with the existing file or
    /// directory untouched when the staging name is taken; otherwise the errors of
    /// [`Database::create`] (the new file is removed again).
    pub fn create_staging_database(
        &self,
        lock: &mut ProfileLock,
        key: &DatabaseKey,
    ) -> Result<Database, StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        self.refuse_an_existing_key_file()?;
        Database::create(&self.sibling(SiblingFile::Staging), key)
    }

    /// [`KeyFiles::create_staging_database`] under the lock `attempt` holds: the
    /// staging database of a T1 creation is built while its recorded attempt
    /// lives, between the set-up of the item and [`KeyFiles::create_t1`] (holder
    /// SL-HOLD-PS967 note 7/6 item 1). The lock stays held by the attempt.
    ///
    /// # Errors
    ///
    /// As [`KeyFiles::create_staging_database`].
    pub fn create_staging_database_for_attempt(
        &self,
        attempt: &mut RecordedAttempt<'_>,
        key: &DatabaseKey,
    ) -> Result<Database, StoreError> {
        self.create_staging_database(attempt.lock_mut(), key)
    }

    /// Removes the staging database and its journal (a missing file is not a
    /// failure): what a creation removes before it builds its database, and
    /// after a build that failed while no key file of it exists. The key file is
    /// not touched: once a creation began its key file, only
    /// [`KeyFiles::clear_incomplete_creation`] removes the staging database, after
    /// the key file.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`](crate::error::KeyFileError::LockOfAnotherDatabase) before any file operation, when
    /// `lock` is not the lock of this database; otherwise the first failure,
    /// as [`StoreError::Io`], after both files were tried.
    pub fn remove_staging(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        self.remove_staging_files(lock)
    }

    /// Renames the staging database onto the database path, in one step, and
    /// makes the rename durable before it returns: the last write of a
    /// creation, after its key file. A database file that is already there is
    /// never replaced (a rename would replace it on unix): it is a profile.
    /// The rename goes through [`FileSystem::promote_staging`](super::FileSystem::promote_staging)
    /// with a promotion minted from `lock` (card PS-880).
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`](crate::error::KeyFileError::LockOfAnotherDatabase) before any file operation, when
    /// `lock` is not the lock of this database; [`StoreError::DatabaseFile`]
    /// with nothing renamed when a database file is there, or appears at the
    /// rename (`AlreadyExists` of the port); [`StoreError::Io`] when the
    /// database path cannot be read or the promotion fails. A failure before
    /// the rename leaves the staging database where it was; a failure of the
    /// sync after it leaves the database at its path, and the key file beside
    /// it opens it.
    pub fn promote_staging(&self, lock: &mut ProfileLock) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        self.refuse_a_database_file()?;
        self.files
            .promote_staging(lock.staging_promotion())
            .map_err(|error| match error.kind() {
                io::ErrorKind::AlreadyExists => StoreError::DatabaseFile,
                _ => StoreError::from(error),
            })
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
