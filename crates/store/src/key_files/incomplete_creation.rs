// SPDX-License-Identifier: AGPL-3.0-only
//! What proves that the files at a database path are the leftover of a creation
//! that did not finish (spec section 3.15.7, "Lifetime"): the one predicate the
//! clearing of an incomplete creation ([`KeyFiles::clear_incomplete_creation`])
//! and the check before a creation, which takes no lock, both read.
//!
//! The proof is positive. A creation writes its key file only beside its own
//! staging database `<db>.creating` ([`KeyFiles::create_staging_database`]
//! refuses to create one beside a key file, and the platform makes the staging
//! entry durable before the key-file name can exist), so:
//!
//! - D, a regular file at the database path (read through
//!   [`FileSystem::is_regular_file`](super::FileSystem::is_regular_file), which
//!   follows a symlink): the path holds a profile;
//! - K, an entry at the key-file name: absent only when its read answers
//!   `NotFound`; a key file of any bytes, malformed or oversized, is there. Its
//!   bytes are never decoded here;
//! - S, a regular file at the staging name `<db>.creating`: its journal alone is
//!   no staging database, nor is a directory at that name.
//!
//! An incomplete creation is `not D and (not K or S)`. A key file with no
//! database and no staging database is the key file of a database the user moved
//! away (a backup, a clean-up, a sync tool): it is the only wrap of that
//! database's root key, so it is never taken for a leftover. The reads are
//! checked in that order, at most three, and none writes.

use pigeon_platform::key_files::{ReadError, SiblingFile};

use super::{KEY_FILE_MAX_LEN, KeyFiles};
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
    /// [`StoreError::DatabaseFile`] when a database file is there;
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
