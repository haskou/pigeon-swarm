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
//!   every rewrite takes the profile lock of this database (PS-862);
//! - every creation, overwrite or removal of a key file, a locator or the
//!   database file goes through a method here that takes `&mut ProfileLock` of
//!   this database and refuses the lock of another database before any file
//!   operation ([`KeyFiles::create`], [`KeyFiles::replace_root_key`],
//!   [`KeyFiles::change_kind`], [`KeyFiles::remove_other_locators`],
//!   [`KeyFiles::remove_profile`], [`KeyFiles::clear_incomplete_creation`],
//!   [`KeyFiles::remove_staging`], [`KeyFiles::promote_staging`]); the
//!   [`FileSystem`] mutators take only a
//!   `pigeon_platform::key_files::KeyFileTarget` minted from that lock (card
//!   PS-865, holder decision SL-HOLD865);
//! - the files are named after the canonical path of the database, the base
//!   of the lock, for reads, writes and modes alike, so every spelling of one
//!   database through a symlink names one key file (card PS-865, finding E11;
//!   a pre-release rename with no migration, producer decision 2026-11-01);
//! - a key file whose mode is wider than owner-only is not refused: it is
//!   reported once with [`KeyFiles::owner_only_modes`] and set back with
//!   [`KeyFiles::restrict_to_owner`] only after a successful unlock (PS-248);
//! - nothing is deleted, truncated or rewritten automatically otherwise.

use std::io;
use std::path::{Path, PathBuf};

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_platform::key_files::{self as platform_files, KeyFileTarget, ReadError, SiblingFile};
use pigeon_platform::profile_lock::{ProfileLock, canonical_database_path};

use crate::error::StoreError;

mod locator;
mod modes;
mod removal;
mod rewrite;
mod staging;

pub use locator::{LOCATOR_MAX_LEN, Locator};
pub use modes::ReportedKeyFile;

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
///
/// The three mutators take a [`KeyFileTarget`], which only the held profile
/// lock of the database mints, and no path (card PS-865, finding E1): an
/// implementation can pass the target on to [`PlatformFiles`] or refuse it,
/// and tells targets apart by `KeyFileTarget::role`, never by a path.
pub trait FileSystem {
    /// Reads a file, refusing more than `max_len` bytes.
    ///
    /// # Errors
    ///
    /// As `pigeon_platform::key_files::read_bounded`.
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError>;
    /// Replaces the file of `target` atomically, owner-only.
    ///
    /// # Errors
    ///
    /// Any I/O failure; the file is then unchanged.
    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()>;
    /// Creates the file of `target` atomically, owner-only, failing if it
    /// exists.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::AlreadyExists`], or any I/O failure.
    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()>;
    /// Removes the file of `target` (a missing file is fine).
    ///
    /// # Errors
    ///
    /// Any other I/O failure.
    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()>;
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
    /// Whether a regular file is at `path`, a link followed (`false` when
    /// nothing or a directory is there): the look at the database path under
    /// the lock (card PS-866; a port, so a double can fail it, SL-PS865 INFO).
    ///
    /// # Errors
    ///
    /// Any failure to read the entry other than its absence.
    fn is_regular_file(&self, path: &Path) -> io::Result<bool> {
        match std::fs::metadata(path) {
            Ok(metadata) => Ok(metadata.is_file()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// The real file system, through `pigeon_platform::key_files`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlatformFiles;

impl FileSystem for PlatformFiles {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        platform_files::read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        platform_files::write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        platform_files::create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        platform_files::remove(target)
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
    /// The canonical path of the database (`profile_lock` rule), the base of
    /// every name below and of the lock.
    database: PathBuf,
    files: &'a dyn FileSystem,
}

impl<'a> KeyFiles<'a> {
    /// The key files of the database at `database` (`<db>`), named after its
    /// canonical path, by the rule of the profile lock: every spelling of one
    /// database through a symlink reads and writes the same key file (card
    /// PS-865, finding E11).
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidPath`] when `database` has no file name to name
    /// the key files after (code review CR-PS021), is a dangling symlink, or
    /// has a canonical file name that ends in the tail of a file beside a
    /// profile, such as `<other>.rootkey` or `foo-wal` (review SL-PS865 item
    /// 1: its key files would be those of another profile); no file is
    /// touched then. [`StoreError::Io`] when its directory cannot be
    /// resolved.
    pub fn new(database: &Path, files: &'a dyn FileSystem) -> Result<Self, StoreError> {
        if database.file_name().is_none() {
            return Err(StoreError::InvalidPath);
        }
        let database = canonical_database_path(database).map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => StoreError::InvalidPath,
            _ => StoreError::from(error),
        })?;
        Ok(Self { database, files })
    }

    /// `<db>.rootkey`, for the reads and the mode checks. Private (card
    /// PS-865, finding E3): no other module gets the path of the key file;
    /// every change of it goes through a method that takes the profile lock.
    /// Tests derive the name from the format above.
    fn key_file_path(&self) -> PathBuf {
        self.sibling(SiblingFile::KeyFile)
    }

    /// `<db>.locator-<kk>`. Private to this module and its children (card
    /// PS-862, SL-PS842H follow-up LOW): no other module gets the raw path of
    /// a locator. Tests derive the name from the format above.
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

    /// The first step of every method that changes a file: `lock` is the lock
    /// of this database, or nothing is read, written or removed. Only paths
    /// are compared, with no file operation through [`FileSystem`]
    /// (SL-PS842H).
    fn refuse_the_lock_of_another_database(&self, lock: &ProfileLock) -> Result<(), StoreError> {
        if lock.is_lock_of(&self.database) {
            Ok(())
        } else {
            Err(StoreError::LockOfAnotherDatabase)
        }
    }

    /// Writes the key files of a new profile: the locator first (if the kind
    /// has one), then the key file. Refuses to touch an existing profile.
    ///
    /// `lock` must be the lock of this database, refused before any file
    /// operation otherwise (card PS-865, finding E4): held from before the
    /// read until after the create, it keeps every other creator, rewrite and
    /// removal of this profile out, so no second creator can replace the
    /// locator between the two steps.
    ///
    /// The key file is read first: only `NotFound` lets the creation go on,
    /// so an existing profile's live locator is never overwritten (review
    /// SL-R-PS021 r3, MEDIUM: overwriting it loses the hardware key for good).
    /// A locator file of this kind that exists while no key file does is the
    /// leftover of a creation that crashed before its key file was written; no
    /// key file names it, so replacing it loses nothing. The key file is still
    /// created exclusively.
    ///
    /// # Errors
    ///
    /// [`StoreError::LockOfAnotherDatabase`] before anything is read, when
    /// `lock` is not the lock of this database; [`StoreError::AlreadyExists`]
    /// (nothing written), [`StoreError::KindMismatch`] or [`StoreError::Io`].
    pub fn create(
        &self,
        lock: &mut ProfileLock,
        key_file: &KeyFile,
        locator: Option<&Locator>,
    ) -> Result<(), StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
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
            self.files.write_atomically(
                Self::locator_target(lock, locator.kind()),
                &locator.encode(),
            )?;
        }
        self.files
            .create_new_atomically(Self::key_file_target(lock), &key_file.encode())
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
