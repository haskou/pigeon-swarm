// SPDX-License-Identifier: AGPL-3.0-only
//! What the folder of a profile holds, asked before a password (ADR 0008 section 2.10, *What a
//! folder holds*).
//!
//! A removal goes in one order, the database first and the key file after it, so one that stopped
//! can leave a key file with no database. [`Profile::exists_in`] says that a profile is there, and
//! a front end would ask for a password that opens nothing. [`Profile::stored_in`] tells the two
//! apart. It looks at the names [`Profile::remove_in`] looks at and decodes the key file only when
//! a database is there. It takes no lock, creates no lock file and changes nothing, so its answer
//! is the one of the moment: `remove_in` and `remove_key_file_alone_in` look again under the lock.

use std::path::Path;

use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{FileSystem, IncompleteCreation, KeyFiles, PlatformFiles},
};

use super::{Profile, ProfileError, environment::ProfileEnvironment};

/// What [`Profile::stored_in`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a front end has one screen for each value and takes no wildcard"
)]
pub enum StoredProfile {
    /// No key file, whatever else is there, or the key file of a creation that did not finish,
    /// beside the staging database of that creation, which the next creation clears.
    ///
    /// A database without its key file is this answer too. No password opens it.
    /// [`Profile::check_new_in`] refuses it with `ProfileError::AlreadyExists`, a creation refuses
    /// it too, and neither removes anything: a front end says that a database file is in the way
    /// and never offers to delete it. What a removal left after its key file went is finished by
    /// [`Profile::remove_in`].
    Nothing,
    /// A database and a key file of a form this version reads. A locator of its second factor that
    /// is missing or damaged does not change the answer: the unlock says why it cannot open.
    Profile,
    /// A key file, damaged or not, with no database and no staging database: a removal that
    /// stopped, or a database that was moved away. The two cannot be told apart, so the user
    /// decides, and [`Profile::remove_key_file_alone_in`] finishes the removal: it never removes a
    /// database that somebody puts back while the user decides.
    KeyFileWithoutDatabase,
    /// A database beside a key file that this version cannot use: malformed, too large, or of a
    /// version it does not know or no longer accepts. Damage and another version cannot be told
    /// apart, and another version of the program may open the profile, so nothing may be offered
    /// for deletion on this answer.
    UnusableKeyFile,
}

impl Profile {
    /// What is stored at `database_path`, read from the names in its folder and from the key file.
    /// No password is asked, no lock is taken and nothing is written.
    ///
    /// # Errors
    /// `ProfileError::Store` when the path, a name or a file, the locator included, could not be
    /// read. It is never one of the four answers, so nothing is known then, and nothing may be
    /// offered for deletion.
    pub fn stored_in(
        database_path: &Path,
        environment: &ProfileEnvironment,
    ) -> Result<StoredProfile, ProfileError> {
        Self::stored_in_through(database_path, environment, &PlatformFiles)
    }

    /// [`Profile::stored_in`] through `files`, so a test can refuse the read of a name.
    pub(super) fn stored_in_through(
        database_path: &Path,
        environment: &ProfileEnvironment,
        files: &dyn FileSystem,
    ) -> Result<StoredProfile, ProfileError> {
        let kdf_cost = environment.environment().kdf_cost();
        let key_files = KeyFiles::with_kdf_cost(database_path, files, kdf_cost)?;
        match key_files.find_incomplete_creation() {
            Ok(
                IncompleteCreation::WithoutKeyFile | IncompleteCreation::KeyFileBesideItsStaging,
            ) => Ok(StoredProfile::Nothing),
            Err(StoreError::KeyFile(KeyFileError::KeyFileWithoutDatabase)) => {
                Ok(StoredProfile::KeyFileWithoutDatabase)
            }
            Err(StoreError::StorageMissingOrPresent) => beside_a_database(&key_files),
            Err(error) => Err(error.into()),
        }
    }
}

/// The answer for a database that is there, by its key file alone.
fn beside_a_database(key_files: &KeyFiles<'_>) -> Result<StoredProfile, ProfileError> {
    match key_files.read_for_unlock() {
        // The key file was decoded before its locator was looked at.
        Ok(_) | Err(StoreError::KeyFile(KeyFileError::LocatorUnusable)) => {
            Ok(StoredProfile::Profile)
        }
        Err(StoreError::KeyFile(KeyFileError::NoProfile)) => Ok(StoredProfile::Nothing),
        Err(error @ StoreError::Io(_)) => Err(error.into()),
        Err(_) => Ok(StoredProfile::UnusableKeyFile),
    }
}
