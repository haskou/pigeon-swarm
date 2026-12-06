// SPDX-License-Identifier: AGPL-3.0-only
//! The key files next to the database (ADR 0008 section 2.10).
//!
//! ```text
//! <db>.rootkey        version 1 | wrapped root key (80 or 94) | wrapped database key (61)
//! <db>.locator-<kk>   version 1 | kind byte | the kind's locator; at most 4096 bytes
//! <db>.t1-attempts    the T1 attempt list (module `attempts`)
//! ```
//!
//! They sit outside `SQLCipher` because they are read before it opens; none holds a secret. Every
//! creation, overwrite or removal of a key file, a locator or the database goes through a method
//! here that takes `&mut ProfileLock` of this database and refuses another lock before any file
//! operation; the files are named after the canonical path of the database. A missing, oversized,
//! truncated, unknown-version or wrong-kind locator is key loss and deletes nothing. A T1 locator
//! (`0x10`) goes only after its name is in the attempt list. Nothing else is deleted, truncated or
//! rewritten automatically. The rules in full: ADR 0008 section 2.10.1, `key_files.rs`.

use std::io;
use std::path::{Path, PathBuf};

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::kdf::cost::KdfCost;
use pigeon_crypto::local_protection::database_key::{DatabaseKey, WrappedDatabaseKey};
use pigeon_crypto::local_protection::{WrappedRootKey, factor_kind_is_none};
use pigeon_crypto::version_window::VersionWindow;
use pigeon_platform::key_files::{KeyFileTarget, ReadError, SiblingFile};
use pigeon_platform::profile_lock::{ProfileLock, canonical_database_path};

use crate::database::Database;
use crate::error::{KeyFileError, StoreError};

mod attempts;
mod file_system;
mod incomplete_creation;
mod locator;
mod modes;
mod removal;
mod remove_anyway;
mod rewrite;
mod staging;
mod superseded;

pub use attempts::CleanUpReport;
pub use file_system::{FileSystem, PlatformFiles};
pub use incomplete_creation::IncompleteCreation;
pub use locator::{LOCATOR_MAX_LEN, Locator};
pub use modes::ReportedKeyFile;
pub use removal::ProfileRemoved;
pub use remove_anyway::{RemoveAnywayConfirmation, RemoveAnywayReport};
pub use rewrite::KindChanged;
pub use superseded::SupersededName;

/// The newest format version of `<db>.rootkey`: the one the writer writes and
/// the highest the reader accepts (ADR 0012 AG4).
const FORMAT_VERSION: u8 = 1;
/// The floor of the key file reader: the lowest format version it accepts. It
/// only goes up, by a decision-log row and a release note (ADR 0012 AG3). The
/// locator file keeps the single-error classification of ADR 0008 section 2.10.
const MIN_KEY_FILE_FORMAT_VERSION: u8 = 1;
/// The key file versions this reader accepts (ADR 0012 AG3 and AG4).
const KEY_FILE_VERSIONS: VersionWindow =
    VersionWindow::new::<MIN_KEY_FILE_FORMAT_VERSION, FORMAT_VERSION>();
/// Largest key file: version, the longest wrapped root key, the database key.
pub const KEY_FILE_MAX_LEN: usize = 1 + WrappedRootKey::MAX_LEN + WrappedDatabaseKey::LEN;

/// The content of `<db>.rootkey`.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyFile {
    /// The root key, wrapped under the password and the factor.
    pub root_key: WrappedRootKey,
    /// The database key, wrapped under the root key.
    pub database_key: WrappedDatabaseKey,
}

impl KeyFile {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![FORMAT_VERSION];
        bytes.extend_from_slice(&self.root_key.to_bytes());
        bytes.extend_from_slice(&self.database_key.to_bytes());
        bytes
    }

    /// Strict read. The version byte is checked first, before the length and
    /// before the wraps inside are parsed, so a file of another version gets
    /// the version error for any size up to [`KEY_FILE_MAX_LEN`] and reaches no
    /// KDF and no AEAD. A larger file never reaches this function: the bounded
    /// read refuses it (`TooLarge`), so a newer file above the cap reports
    /// [`KeyFileError::KeyFileMalformed`].
    ///
    /// The KDF header of the wrapped root key is read under `cost`
    /// ([`KeyFiles::with_kdf_cost`]); with [`KdfCost::PRODUCTION`] a header
    /// outside the product window is malformed, before any derivation.
    fn decode(bytes: &[u8], cost: KdfCost) -> Result<Self, StoreError> {
        let Some((&version, rest)) = bytes.split_first() else {
            return Err(StoreError::KeyFile(KeyFileError::KeyFileMalformed));
        };
        check_key_file_version(version)?;
        let split = rest
            .len()
            .checked_sub(WrappedDatabaseKey::LEN)
            .ok_or(StoreError::KeyFile(KeyFileError::KeyFileMalformed))?;
        let (root_key, database_key) = rest.split_at(split);
        Ok(Self {
            root_key: WrappedRootKey::from_bytes_with_cost(root_key, cost).map_err(wrap_error)?,
            database_key: WrappedDatabaseKey::from_bytes(database_key).map_err(wrap_error)?,
        })
    }

    /// The factor kind the wrapped root key names.
    #[must_use]
    pub const fn factor_kind(&self) -> u8 {
        self.root_key.factor_kind_id()
    }
}

/// The key file version must lie in `[MIN_KEY_FILE_FORMAT_VERSION,
/// FORMAT_VERSION]` (ADR 0012 AG3 and AG4).
fn check_key_file_version(version: u8) -> Result<(), StoreError> {
    KEY_FILE_VERSIONS.check(
        version,
        StoreError::KeyFile(KeyFileError::KeyFileVersionBelowFloor),
        StoreError::KeyFile(KeyFileError::KeyFileVersionUnknown),
    )
}

/// A fault inside a wrap of the key file: the wraps' own version errors keep
/// their identity (a wrap written by a newer release is not "malformed"); any
/// other fault is a malformed key file.
fn wrap_error(error: LocalProtectionError) -> StoreError {
    match error {
        LocalProtectionError::FormatVersionBelowFloor
        | LocalProtectionError::FormatVersionUnknown => StoreError::Protection(error),
        _ => StoreError::KeyFile(KeyFileError::KeyFileMalformed),
    }
}

/// The key files of one database.
pub struct KeyFiles<'a> {
    /// The canonical path of the database (`profile_lock` rule), the base of
    /// every name below and of the lock.
    database: PathBuf,
    files: &'a dyn FileSystem,
    /// The Argon2id cost policy whose KDF header window every read of a key file
    /// uses ([`KeyFiles::with_kdf_cost`]); [`KdfCost::PRODUCTION`] for
    /// [`KeyFiles::new`].
    kdf_cost: KdfCost,
}

impl<'a> KeyFiles<'a> {
    /// The key files of the database at `database` (`<db>`), named after its
    /// canonical path, so every spelling of one database through a symlink reads
    /// and writes the same key file.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::InvalidPath`], with no file touched, when `database` has no
    /// file name, is a dangling symlink, or has a canonical file name that ends in
    /// the tail of a file beside a profile (`<other>.rootkey`, `foo-wal`: its key
    /// files would be those of another profile). [`StoreError::Io`] when its
    /// directory cannot be resolved.
    pub fn new(database: &Path, files: &'a dyn FileSystem) -> Result<Self, StoreError> {
        Self::with_kdf_cost(database, files, KdfCost::PRODUCTION)
    }

    /// The key files of `database` as [`KeyFiles::new`], reading the KDF header
    /// of every wrapped root key under `cost` instead of the product window. A
    /// product build passes [`KdfCost::PRODUCTION`] (the `KeyFiles::new` form);
    /// the test cost of `pigeon_crypto::kdf::cost::test_cost` exists only with
    /// the crypto `test-support` feature, which a product build does not
    /// compile, so no product code can pass it (ADR 0004 section 9).
    ///
    /// # Errors
    ///
    /// As [`KeyFiles::new`].
    pub fn with_kdf_cost(
        database: &Path,
        files: &'a dyn FileSystem,
        cost: KdfCost,
    ) -> Result<Self, StoreError> {
        if database.file_name().is_none() {
            return Err(StoreError::KeyFile(KeyFileError::InvalidPath));
        }
        let database = canonical_database_path(database).map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => StoreError::KeyFile(KeyFileError::InvalidPath),
            _ => StoreError::from(error),
        })?;
        Ok(Self {
            database,
            files,
            kdf_cost: cost,
        })
    }

    /// `<db>.rootkey`, for the reads and the mode checks. Private: no other module
    /// gets the path of the key file, so every change of it goes through a method
    /// that takes the profile lock.
    fn key_file_path(&self) -> PathBuf {
        self.sibling(SiblingFile::KeyFile)
    }

    /// `<db>.locator-<kk>`. Private to this module and its children: no other
    /// module gets the raw path of a locator.
    fn locator_path(&self, kind: u8) -> PathBuf {
        self.sibling(SiblingFile::Locator(kind))
    }

    /// `<db><suffix>` of `file`, by the one rendering of the platform
    /// (`SiblingFile::suffix`, ADR 0008 section 2.10), so a read names the
    /// file a target names.
    fn sibling(&self, file: SiblingFile) -> PathBuf {
        let mut name = self.database.as_os_str().to_owned();
        name.push(file.suffix());
        PathBuf::from(name)
    }

    /// The target of `<db>.rootkey`, minted from `lock`. Call it only after
    /// [`KeyFiles::refuse_the_lock_of_another_database`]: the target names the
    /// files of the lock's database.
    fn key_file_target(lock: &mut ProfileLock) -> KeyFileTarget<'_> {
        lock.sibling_target(SiblingFile::KeyFile)
    }

    /// The target of `<db>.locator-<kk>`, minted from `lock`, as
    /// [`KeyFiles::key_file_target`].
    fn locator_target(lock: &mut ProfileLock, kind: u8) -> KeyFileTarget<'_> {
        lock.sibling_target(SiblingFile::Locator(kind))
    }

    /// The first step of every method that changes a file: `lock` is the lock of
    /// this database, or nothing is read, written or removed. Only paths are
    /// compared, with no file operation through [`FileSystem`].
    fn refuse_the_lock_of_another_database(&self, lock: &ProfileLock) -> Result<(), StoreError> {
        lock.is_lock_of(&self.database)
            .then_some(())
            .ok_or(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    }

    /// Judges the directory of this profile at the canonical path of its
    /// database, as the profile lock and `create_new_private` judge it
    /// (`pigeon_platform::key_files::check_profile_directory`): a volume that
    /// keeps file owners, and a directory, and directories above it, that no
    /// other user can change. Reads only; asked before a file of the profile is
    /// read without the lock (a first run, the question whether a profile is
    /// there).
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] of kind `Unsupported` for a volume that keeps no
    /// owner, `PermissionDenied` for a directory the rules refuse, or the kind
    /// of the error of a read.
    pub fn check_profile_directory(&self) -> Result<(), StoreError> {
        pigeon_platform::key_files::check_profile_directory(&self.database)
            .map_err(StoreError::from)
    }

    /// Opens the database of this profile at its canonical path, the path
    /// `lock` was taken for and whose directory it judged, never at the
    /// caller's spelling: `SQLite` resolves a spelling through a link again
    /// when it opens the file, and a link another user may change would hand
    /// it a database, and the journal beside it, in a directory nobody judged.
    ///
    /// The profile directory is judged again first
    /// (`ProfileLock::verify_directory`): no database, and no journal `SQLite`
    /// creates beside it, is opened in a directory put in the place of the one
    /// the lock judged.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before anything is opened, when
    /// `lock` is not the lock of this database; [`StoreError::Io`] of kind
    /// `PermissionDenied` before anything is opened, when the profile directory
    /// is no longer the one the lock judged or is refused now; the errors of
    /// [`Database::open`] otherwise.
    pub fn open_database(
        &self,
        lock: &mut ProfileLock,
        key: &DatabaseKey,
    ) -> Result<Database, StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        lock.verify_directory()?;
        Database::open(&self.database, key)
    }

    /// Writes the key files of a new profile: the locator first (if the kind has
    /// one), then the key file, created exclusively. Refuses an existing profile.
    ///
    /// `lock`, held from before the read until after the create, keeps every other
    /// creator, rewrite and removal out, so nobody replaces the locator between the
    /// two steps. Only a `NotFound` key file lets the creation go on: overwriting a
    /// live locator loses the hardware key for good. A locator with no key file is
    /// the leftover of a crashed creation; no key file names it, so replacing it
    /// loses nothing.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before anything is read, when
    /// `lock` is not the lock of this database;
    /// [`KeyFileError::T1LocatorNeedsAnAttempt`] for a locator of kind `0x10`,
    /// whose one writer is [`KeyFiles::create_t1`];
    /// [`KeyFileError::AlreadyExists`] (nothing written),
    /// [`KeyFileError::KindMismatch`] or [`StoreError::Io`].
    pub fn create(
        &self,
        lock: &mut ProfileLock,
        key_file: &KeyFile,
        locator: Option<&Locator>,
    ) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        attempts::refuse_a_bare_t1_locator(locator)?;
        check_pair(key_file, locator)?;
        self.write_new_profile(lock, key_file, locator)
    }

    /// The writes of [`KeyFiles::create`], after its checks: the key file is read
    /// first and only `NotFound` goes on, then the files. It never reads or writes
    /// a locator of kind `0x10`: it refuses one, and a stale one is a stray that the
    /// next unlock lists.
    fn write_new_profile(
        &self,
        lock: &mut ProfileLock,
        key_file: &KeyFile,
        locator: Option<&Locator>,
    ) -> Result<(), StoreError> {
        self.refuse_an_existing_key_file()?;
        self.write_the_files_of_a_new_profile(lock, key_file, locator)
    }

    /// The locator (if the kind has one), then the key file, created
    /// exclusively; the shared tail of [`KeyFiles::create`] and
    /// [`KeyFiles::create_t1`] once the key file was found absent.
    fn write_the_files_of_a_new_profile(
        &self,
        lock: &mut ProfileLock,
        key_file: &KeyFile,
        locator: Option<&Locator>,
    ) -> Result<(), StoreError> {
        if let Some(locator) = locator {
            self.files.write_atomically(
                Self::locator_target(lock, locator.kind()),
                &locator.encode(),
            )?;
        }
        self.files
            .create_new_atomically(Self::key_file_target(lock), &key_file.encode())
            .map_err(|error| match error.kind() {
                io::ErrorKind::AlreadyExists => StoreError::KeyFile(KeyFileError::AlreadyExists),
                _ => StoreError::from(error),
            })
    }

    /// Reads what an unlock needs: the key file and the locator of its kind
    /// (none for T2).
    ///
    /// # Errors
    ///
    /// [`KeyFileError::NoProfile`], [`KeyFileError::KeyFileMalformed`],
    /// [`KeyFileError::KeyFileVersionBelowFloor`],
    /// [`KeyFileError::KeyFileVersionUnknown`] (checked first, for files up to
    /// [`KEY_FILE_MAX_LEN`]; a larger file is `KeyFileMalformed`), the version
    /// errors of the wraps inside (as [`StoreError::Protection`]),
    /// [`KeyFileError::LocatorUnusable`] (key loss) or [`StoreError::Io`].
    pub fn read_for_unlock(&self) -> Result<(KeyFile, Option<Locator>), StoreError> {
        let key_file = match self
            .files
            .read_bounded(&self.key_file_path(), KEY_FILE_MAX_LEN)
        {
            Ok(bytes) => KeyFile::decode(&bytes, self.kdf_cost)?,
            Err(ReadError::NotFound) => return Err(KeyFileError::NoProfile.into()),
            Err(ReadError::TooLarge) => return Err(KeyFileError::KeyFileMalformed.into()),
            Err(ReadError::Io(error)) => return Err(error.into()),
        };
        let kind = key_file.factor_kind();
        if factor_kind_is_none(kind) {
            return Ok((key_file, None));
        }
        let locator = match self
            .files
            .read_bounded(&self.locator_path(kind), LOCATOR_MAX_LEN)
        {
            Ok(bytes) => Locator::decode(kind, &bytes)?,
            Err(ReadError::NotFound | ReadError::TooLarge) => {
                return Err(KeyFileError::LocatorUnusable.into());
            }
            Err(ReadError::Io(error)) => return Err(error.into()),
        };
        Ok((key_file, Some(locator)))
    }
}

/// The key file's kind and the locator agree: a locator exactly when the
/// kind has one, of the same kind.
fn check_pair(key_file: &KeyFile, locator: Option<&Locator>) -> Result<(), StoreError> {
    let kind = key_file.factor_kind();
    let agree = match locator {
        None => factor_kind_is_none(kind),
        Some(locator) => locator.kind() == kind,
    };
    if agree {
        Ok(())
    } else {
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    }
}
