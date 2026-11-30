// SPDX-License-Identifier: AGPL-3.0-only
//! What proves that the files at a database path are the leftover of a creation that did not
//! finish (spec section 3.15.7, "Lifetime"): the one predicate that the clearing of an incomplete
//! creation ([`KeyFiles::clear_incomplete_creation`]) and the check before a creation both read.
//!
//! The proof is positive. A creation writes its key file only beside its own staging database
//! `<db>.creating`, so with D a regular file at the database path (a symlink is followed), K an
//! entry at the key-file name (absent only when its read answers `NotFound`; its bytes are never
//! decoded) and S a regular file at the staging name (its journal alone, or a directory, is none),
//! an incomplete creation is `not D and (not K or S)`. A key file with no database and no staging
//! database is the key file of a database the user moved away; it is the only wrap of that
//! database's root key, so it is never taken for a leftover. The reads run in that order, at most
//! three, and none writes. Rules: ADR 0008 section 2.10.

use std::{ffi::OsString, path::Path};

use pigeon_platform::key_files::{ReadError, SiblingFile};

use super::{KEY_FILE_MAX_LEN, KeyFiles, staging::STAGING_FILES};
use crate::error::{KeyFileError, StoreError};

/// What a creation that did not finish left at a database path, by the rule of
/// the module documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncompleteCreation {
    /// No key file: whatever else is there (a staging database, a locator, the
    /// attempt list) opens no database.
    WithoutKeyFile,
    /// A key file beside the staging database of its own creation, which never
    /// reached the database path.
    KeyFileBesideItsStaging,
}

impl KeyFiles<'_> {
    /// Reads what is at the database path and answers whether it is an
    /// incomplete creation (see the module documentation for the rule). Reads
    /// only, takes no lock: the clearing reads it again under the profile lock,
    /// and a check without the lock never decides a removal.
    ///
    /// # Errors
    ///
    /// [`StoreError::StorageMissingOrPresent`] when a database file is there;
    /// [`KeyFileError::KeyFileWithoutDatabase`] when a key file is there without
    /// its staging database; [`StoreError::Io`] when the database path, the key
    /// file or the staging name cannot be read (never taken for an absence).
    pub fn find_incomplete_creation(&self) -> Result<IncompleteCreation, StoreError> {
        self.refuse_a_database_file()?;
        if !self.key_file_is_there()? {
            return Ok(IncompleteCreation::WithoutKeyFile);
        }
        if self
            .files
            .is_regular_file(&self.sibling(SiblingFile::Staging))?
        {
            Ok(IncompleteCreation::KeyFileBesideItsStaging)
        } else {
            Err(StoreError::KeyFile(KeyFileError::KeyFileWithoutDatabase))
        }
    }

    /// The file names, with no directory, that [`KeyFiles::clear_incomplete_creation`]
    /// removes at this database path besides the locators: the key file, the
    /// staging database and its journal, in the order of the clearing. A caller
    /// that tells the user which files a failed clearing left names these, so
    /// the list follows the name of each file and never a copy of its suffix.
    #[must_use]
    pub fn incomplete_creation_file_names(&self) -> Vec<OsString> {
        [SiblingFile::KeyFile]
            .into_iter()
            .chain(STAGING_FILES)
            .filter_map(|file| self.sibling(file).file_name().map(OsString::from))
            .collect()
    }

    /// The directory that holds the files of [`KeyFiles::incomplete_creation_file_names`]: the
    /// parent of the canonical database path, the same base the names are built on, so a caller
    /// never tells one directory with the names of another (a database path that is a symlink
    /// to a file elsewhere).
    #[must_use]
    pub fn profile_directory(&self) -> &Path {
        self.database.parent().unwrap_or_else(|| Path::new("/"))
    }

    /// [`KeyFileError::AlreadyExists`] unless the key file is absent: any other
    /// answer of its read, an error included, may be an existing profile. The
    /// creation of a key file and of a staging database both refuse through it.
    pub(super) fn refuse_an_existing_key_file(&self) -> Result<(), StoreError> {
        match self.key_file_is_there() {
            Ok(false) => Ok(()),
            Ok(true) | Err(_) => Err(KeyFileError::AlreadyExists.into()),
        }
    }

    /// K of the module documentation: whether the key-file name holds an entry.
    /// Only `NotFound` is an absence; a file above the cap is there. The bytes
    /// are read under the cap and never decoded.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] when the name cannot be read.
    fn key_file_is_there(&self) -> Result<bool, StoreError> {
        match self
            .files
            .read_bounded(&self.key_file_path(), KEY_FILE_MAX_LEN)
        {
            Ok(_) | Err(ReadError::TooLarge) => Ok(true),
            Err(ReadError::NotFound) => Ok(false),
            Err(ReadError::Io(error)) => Err(error.into()),
        }
    }
}
