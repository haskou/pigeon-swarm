// SPDX-License-Identifier: AGPL-3.0-only
//! The key files next to the database (ADR 0008 section 2.10; names and
//! formats are PS-021's, producer decision D3).
//!
//! ```text
//! <db>.rootkey           version 1 ‖ wrapped root key (80 or 94) ‖ wrapped database key (61)
//! <db>.locator-<kk>      version 1 ‖ kind byte ‖ the kind's locator; at most 4096 bytes
//!                        (<kk> = the kind id in two lower-case hex digits, e.g. `locator-01`)
//! ```
//!
//! Both are outside `SQLCipher` because they are read before it opens; none
//! holds a secret (the root key and the database key are sealed, a locator
//! only finds a hardware key). They are written through
//! `pigeon_platform::key_files`: owner-only (0600), `fsync`, atomic rename,
//! directory `fsync`.
//!
//! Rules of ADR 0008 section 2.10:
//!
//! - the reader opens the locator whose kind equals the wrap's kind and ignores
//!   the others; a missing, oversized, truncated, unknown-version or
//!   wrong-kind locator is key loss ([`StoreError::LocatorUnusable`]) and
//!   deletes nothing;
//! - a kind change writes in this order: (1) the new kind's locator, (2) the
//!   new `<db>.rootkey` whose wrap names the new kind, (3) only then removes the
//!   old kind's locator. A crash at any point leaves a key file whose kind has
//!   its locator. A locator of another kind left by a crash is removed only
//!   after an unlock of that key file ([`KeyFiles::remove_other_locators`]);
//! - a key file whose mode is wider than owner-only is not refused: it is
//!   reported once with [`KeyFiles::owner_only_modes`] and set back with
//!   [`KeyFiles::restrict_to_owner`] only after a successful unlock (PS-248);
//! - nothing is deleted, truncated or rewritten automatically otherwise.

use std::io;
use std::path::{Path, PathBuf};

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_platform::key_files::{self as platform_files, ReadError};

use crate::error::StoreError;

mod locator;
mod modes;

use locator::KINDS_WITH_A_LOCATOR;
pub use locator::{LOCATOR_MAX_LEN, Locator};

/// The newest format version of `<db>.rootkey`: the one the writer writes and
/// the highest the reader accepts (ADR 0012 AG4).
const FORMAT_VERSION: u8 = 1;
/// The floor of the key file reader: the lowest format version it accepts. It
/// only goes up, by a decision-log row and a release note (ADR 0012 AG3). The
/// coexistence window of v1 is `[1, 1]`. The locator file keeps the
/// single-error classification of ADR 0008 section 2.10.
const MIN_KEY_FILE_FORMAT_VERSION: u8 = 1;
const _: () = assert!(MIN_KEY_FILE_FORMAT_VERSION <= FORMAT_VERSION);
/// Largest key file: version, the longest wrapped root key, the database key.
pub const KEY_FILE_MAX_LEN: usize = 1 + WrappedRootKey::MAX_LEN + WrappedDatabaseKey::LEN;
/// The factor kind of tier T2 (`none`, ADR 0008 section 2.8): no locator.
const KIND_NONE: u8 = 0x20;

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
    /// [`StoreError::KeyFileMalformed`].
    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let Some((&version, rest)) = bytes.split_first() else {
            return Err(StoreError::KeyFileMalformed);
        };
        check_key_file_version(version)?;
        let split = rest
            .len()
            .checked_sub(WrappedDatabaseKey::LEN)
            .ok_or(StoreError::KeyFileMalformed)?;
        let (root_key, database_key) = rest.split_at(split);
        Ok(Self {
            root_key: WrappedRootKey::from_bytes(root_key).map_err(wrap_error)?,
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
const fn check_key_file_version(version: u8) -> Result<(), StoreError> {
    if version < MIN_KEY_FILE_FORMAT_VERSION {
        Err(StoreError::KeyFileVersionBelowFloor)
    } else if version > FORMAT_VERSION {
        Err(StoreError::KeyFileVersionUnknown)
    } else {
        Ok(())
    }
}

/// A fault inside a wrap of the key file: the wraps' own version errors keep
/// their identity (a wrap written by a newer release is not "malformed"); any
/// other fault is a malformed key file.
fn wrap_error(error: LocalProtectionError) -> StoreError {
    match error {
        LocalProtectionError::FormatVersionBelowFloor
        | LocalProtectionError::FormatVersionUnknown => StoreError::Protection(error),
        _ => StoreError::KeyFileMalformed,
    }
}

/// The file operations the order of section 2.10 is made of. The product
/// uses [`PlatformFiles`]; the crash tests wrap it to stop after any step.
pub trait FileSystem {
    /// Reads a file, refusing more than `max_len` bytes.
    ///
    /// # Errors
    ///
    /// As `pigeon_platform::key_files::read_bounded`.
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError>;
    /// Replaces a file atomically, owner-only.
    ///
    /// # Errors
    ///
    /// Any I/O failure; the file is then unchanged.
    fn write_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()>;
    /// Creates a file atomically, owner-only, failing if it exists.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::AlreadyExists`], or any I/O failure.
    fn create_new_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()>;
    /// Removes a file (a missing file is fine).
    ///
    /// # Errors
    ///
    /// Any other I/O failure.
    fn remove(&self, path: &Path) -> io::Result<()>;
    /// Whether only the owner may read or write the file (always `true`
    /// where the profile ACL protects it).
    ///
    /// # Errors
    ///
    /// The file's metadata cannot be read.
    fn is_owner_only(&self, path: &Path) -> io::Result<bool>;
    /// Sets the file back to owner-only (0600 on unix; nothing elsewhere).
    ///
    /// # Errors
    ///
    /// The permissions cannot be changed.
    fn restrict_to_owner(&self, path: &Path) -> io::Result<()>;
}

/// The real file system, through `pigeon_platform::key_files`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlatformFiles;

impl FileSystem for PlatformFiles {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        platform_files::read_bounded(path, max_len)
    }

    fn write_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        platform_files::write_atomically(path, bytes)
    }

    fn create_new_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        platform_files::create_new_atomically(path, bytes)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        platform_files::remove(path)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        platform_files::is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        platform_files::restrict_to_owner(path)
    }
}

/// The key files of one database.
pub struct KeyFiles<'a> {
    database: PathBuf,
    /// The database's file name, checked to exist at construction.
    file_name: std::ffi::OsString,
    files: &'a dyn FileSystem,
}

impl<'a> KeyFiles<'a> {
    /// The key files of the database at `database` (`<db>`).
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidPath`] when `database` has no file name to name
    /// the key files after (code review CR-PS021).
    pub fn new(database: &Path, files: &'a dyn FileSystem) -> Result<Self, StoreError> {
        let Some(file_name) = database.file_name() else {
            return Err(StoreError::InvalidPath);
        };
        Ok(Self {
            database: database.to_path_buf(),
            file_name: file_name.to_os_string(),
            files,
        })
    }

    /// `<db>.rootkey`.
    #[must_use]
    pub fn key_file_path(&self) -> PathBuf {
        self.sibling("rootkey")
    }

    /// `<db>.locator-<kk>`.
    #[must_use]
    pub fn locator_path(&self, kind: u8) -> PathBuf {
        self.sibling(&format!("locator-{kind:02x}"))
    }

    fn sibling(&self, suffix: &str) -> PathBuf {
        let mut name = self.file_name.clone();
        name.push(".");
        name.push(suffix);
        self.database.with_file_name(name)
    }

    /// Writes the key files of a new profile: the locator first (if the kind
    /// has one), then the key file. Refuses to touch an existing profile.
    ///
    /// The key file is read first: only `NotFound` lets the creation go on,
    /// so an existing profile's live locator is never overwritten (review
    /// SL-R-PS021 r3, MEDIUM: overwriting it loses the hardware key for good).
    /// A locator file of this kind that exists while no key file does is the
    /// leftover of a creation that crashed before its key file was written; no
    /// key file names it, so replacing it loses nothing. The exclusive create
    /// of the key file stays as the guard against two creators racing; in
    /// that race the losing creator may still replace the winner's locator
    /// between the two steps (one process per profile is the caller's rule).
    ///
    /// # Errors
    ///
    /// [`StoreError::AlreadyExists`] (nothing written), [`StoreError::KindMismatch`]
    /// or [`StoreError::Io`].
    pub fn create(&self, key_file: &KeyFile, locator: Option<&Locator>) -> Result<(), StoreError> {
        check_pair(key_file, locator)?;
        match self
            .files
            .read_bounded(&self.key_file_path(), KEY_FILE_MAX_LEN)
        {
            Err(ReadError::NotFound) => {}
            Ok(_) | Err(ReadError::TooLarge | ReadError::Io(_)) => {
                return Err(StoreError::AlreadyExists);
            }
        }
        if let Some(locator) = locator {
            self.files
                .write_atomically(&self.locator_path(locator.kind()), &locator.encode())?;
        }
        self.files
            .create_new_atomically(&self.key_file_path(), &key_file.encode())
            .map_err(|error| match error.kind() {
                io::ErrorKind::AlreadyExists => StoreError::AlreadyExists,
                _ => StoreError::from(error),
            })
    }

    /// Reads what an unlock needs: the key file and the locator of its kind
    /// (none for T2).
    ///
    /// # Errors
    ///
    /// [`StoreError::NoProfile`], [`StoreError::KeyFileMalformed`],
    /// [`StoreError::KeyFileVersionBelowFloor`],
    /// [`StoreError::KeyFileVersionUnknown`] (checked first, for files up to
    /// [`KEY_FILE_MAX_LEN`]; a larger file is `KeyFileMalformed`), the version
    /// errors of the wraps inside (as [`StoreError::Protection`]),
    /// [`StoreError::LocatorUnusable`] (key loss) or [`StoreError::Io`].
    pub fn read_for_unlock(&self) -> Result<(KeyFile, Option<Locator>), StoreError> {
        let key_file = match self
            .files
            .read_bounded(&self.key_file_path(), KEY_FILE_MAX_LEN)
        {
            Ok(bytes) => KeyFile::decode(&bytes)?,
            Err(ReadError::NotFound) => return Err(StoreError::NoProfile),
            Err(ReadError::TooLarge) => return Err(StoreError::KeyFileMalformed),
            Err(ReadError::Io(error)) => return Err(error.into()),
        };
        let kind = key_file.factor_kind();
        if kind == KIND_NONE {
            return Ok((key_file, None));
        }
        let locator = match self
            .files
            .read_bounded(&self.locator_path(kind), LOCATOR_MAX_LEN)
        {
            Ok(bytes) => Locator::decode(kind, &bytes)?,
            Err(ReadError::NotFound | ReadError::TooLarge) => {
                return Err(StoreError::LocatorUnusable);
            }
            Err(ReadError::Io(error)) => return Err(error.into()),
        };
        Ok((key_file, Some(locator)))
    }

    /// Replaces the wrapped root key when the kind does not change (password
    /// change, raised parameters, floor re-wrap): one atomic write. The stored
    /// wrapped database key is carried over byte for byte; this function
    /// cannot replace or drop it (review SL-R-PS021 finding 4).
    ///
    /// # Errors
    ///
    /// [`StoreError::KindMismatch`] if `root_key` names another kind than the
    /// stored one, the errors of [`KeyFiles::read_for_unlock`], and
    /// [`StoreError::Io`].
    pub fn replace_root_key(&self, root_key: &WrappedRootKey) -> Result<(), StoreError> {
        let (current, _) = self.read_for_unlock()?;
        if current.factor_kind() != root_key.factor_kind_id() {
            return Err(StoreError::KindMismatch);
        }
        let replaced = KeyFile {
            root_key: root_key.clone(),
            database_key: current.database_key,
        };
        self.files
            .write_atomically(&self.key_file_path(), &replaced.encode())?;
        Ok(())
    }

    /// An explicit kind change (ADR 0008 section 2.9 rule 3), in the order of
    /// section 2.10: new locator, new key file, then the old locator removed.
    /// As in [`KeyFiles::replace_root_key`], only the wrapped root key is
    /// given; the stored database key is carried over unchanged.
    ///
    /// # Errors
    ///
    /// [`StoreError::KindMismatch`] when `root_key` and `new_locator` disagree
    /// or the kind does not change, and [`StoreError::Io`] from any step; the
    /// files then still open under one kind (the old one before step 2
    /// completes, the new one after).
    pub fn change_kind(
        &self,
        root_key: &WrappedRootKey,
        new_locator: Option<&Locator>,
    ) -> Result<(), StoreError> {
        let (current, _) = self.read_for_unlock()?;
        let old_kind = current.factor_kind();
        let key_file = KeyFile {
            root_key: root_key.clone(),
            database_key: current.database_key,
        };
        if old_kind == key_file.factor_kind() {
            return Err(StoreError::KindMismatch);
        }
        check_pair(&key_file, new_locator)?;
        if let Some(locator) = new_locator {
            self.files
                .write_atomically(&self.locator_path(locator.kind()), &locator.encode())?;
        }
        self.files
            .write_atomically(&self.key_file_path(), &key_file.encode())?;
        if old_kind != KIND_NONE {
            self.files.remove(&self.locator_path(old_kind))?;
        }
        Ok(())
    }

    /// After a successful unlock: removes the locators of every kind but the
    /// stored key file's (left by a crash during a kind change, ADR 0008
    /// section 2.10). The token must name the stored wrapped root key, re-read
    /// here: the wrap its unlock opened, or the raised wrap stored after it
    /// (PS-247, PS-841). A token of another kind or of another key file
    /// removes nothing; nor does one from before a re-wrap.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnlockTokenMismatch`] before any removal when the token
    /// does not name the stored wrap, the errors of
    /// [`KeyFiles::read_for_unlock`], or [`StoreError::Io`].
    pub fn remove_other_locators(&self, unlocked: UnlockedKind) -> Result<(), StoreError> {
        let (current, _) = self.read_for_unlock()?;
        if !unlocked.names(&current.root_key) {
            return Err(StoreError::UnlockTokenMismatch);
        }
        let kind = current.factor_kind();
        for other in KINDS_WITH_A_LOCATOR
            .into_iter()
            .filter(|other| *other != kind)
        {
            self.files.remove(&self.locator_path(other))?;
        }
        Ok(())
    }
}

/// The key file's kind and the locator agree: a locator exactly when the
/// kind has one, of the same kind.
fn check_pair(key_file: &KeyFile, locator: Option<&Locator>) -> Result<(), StoreError> {
    let kind = key_file.factor_kind();
    let agree = match locator {
        None => kind == KIND_NONE,
        Some(locator) => locator.kind() == kind,
    };
    if agree {
        Ok(())
    } else {
        Err(StoreError::KindMismatch)
    }
}
