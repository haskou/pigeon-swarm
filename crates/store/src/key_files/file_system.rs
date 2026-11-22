// SPDX-License-Identifier: AGPL-3.0-only
//! The port of the file operations of the key files, [`FileSystem`], and its
//! product adapter [`PlatformFiles`] (ADR 0008 section 2.10). Moved out of the
//! parent module unchanged when the port gained the promotion of the staging
//! database (card PS-880, holder amendment A6: the parent was at the file size
//! limit); both are re-exported at their old path,
//! `pigeon_store::key_files`.

use std::io;
use std::path::Path;

use pigeon_platform::key_files::{
    self as platform_files, KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt,
    RemoveAnywayError, StagingPromotion,
};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};

use super::superseded::SupersededName;

/// The file operations the order of section 2.10 is made of. The product
/// uses [`PlatformFiles`]; the crash tests wrap it to stop after any step.
///
/// The three mutators take a [`KeyFileTarget`], which only the held profile
/// lock of the database mints, and no path (card PS-865, finding E1): an
/// implementation can pass the target on to [`PlatformFiles`] or refuse it,
/// and tells targets apart by `KeyFileTarget::role`, never by a path. The
/// rename of the staging database takes a [`StagingPromotion`], minted from
/// the lock the same way (card PS-880).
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
    /// Renames the staging database of `promotion` onto its database path and
    /// makes the rename durable (`pigeon_platform::key_files::promote_staging`,
    /// card PS-880). Required, with no default: a double either passes the
    /// promotion on to [`PlatformFiles`] or fails it, and never reaches the
    /// disk on its own.
    ///
    /// # Errors
    ///
    /// As `pigeon_platform::key_files::promote_staging`.
    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()>;
    /// Appends the name of `prepared` to the attempt list `target` names and
    /// returns the attempt the durable write mints
    /// (`pigeon_platform::key_files::record_attempt`, card PS-967). Required,
    /// with no default: a double either passes the call on to [`PlatformFiles`]
    /// or fails it; it cannot mint an attempt of its own.
    ///
    /// # Errors
    ///
    /// As `pigeon_platform::key_files::record_attempt`.
    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError>;
    /// Drops exactly `names` from the attempt list `target` names, and removes
    /// the file when none is left (`pigeon_platform::key_files::retire_attempts`,
    /// card PS-967). Required, like [`Self::record_attempt`].
    ///
    /// # Errors
    ///
    /// As `pigeon_platform::key_files::retire_attempts`.
    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()>;
    /// Lists `name` with origin `0x02` in the attempt list `target` names
    /// (`pigeon_platform::key_files::record_superseded_name`, card PS-843).
    /// Required, with no default: a double either passes the name on to
    /// [`PlatformFiles`] or fails it; it cannot make a [`SupersededName`], whose
    /// one minting site reads this profile's locator of kind `0x10`.
    ///
    /// # Errors
    ///
    /// As `pigeon_platform::key_files::record_superseded_name`.
    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError>;
    /// Drops `names` from the attempt list `target` names although the store did
    /// not prove their items gone, for a remove-anyway the user confirmed
    /// (`pigeon_platform::key_files::remove_attempts_anyway`, which refuses a `0x02`
    /// or an unlisted name with nothing written). The default body drops nothing
    /// and answers [`RemoveAnywayError::Io`] of kind `Unsupported`, so a double
    /// that does not override it never forgets an attempt; only [`PlatformFiles`]
    /// overrides it.
    ///
    /// # Errors
    ///
    /// As `pigeon_platform::key_files::remove_attempts_anyway`; the default always.
    fn remove_attempts_anyway(
        &self,
        _target: KeyFileTarget<'_>,
        _names: &[KeyLocator],
    ) -> Result<(), RemoveAnywayError> {
        Err(RemoveAnywayError::Io(io::ErrorKind::Unsupported))
    }
    /// Whether only the owner may read or write the file (unix mode bits;
    /// off unix there is no answer, never `true`).
    ///
    /// # Errors
    ///
    /// The file's metadata cannot be read; `Unsupported` off unix.
    fn is_owner_only(&self, path: &Path) -> io::Result<bool>;
    /// Sets the file back to owner-only (0600 on unix; off unix it is not
    /// done and the answer is an error, never success).
    ///
    /// # Errors
    ///
    /// The permissions cannot be changed; `Unsupported` off unix.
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

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        platform_files::promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        platform_files::record_attempt(target, prepared)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        platform_files::retire_attempts(target, names)
    }

    /// The one store caller of the platform writer (holder SL-HOLD-PS843-r2 2/6
    /// W2 (b)).
    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        platform_files::record_superseded_name(target, name.name())
    }

    /// The one store caller of the platform writer of a remove-anyway.
    fn remove_attempts_anyway(
        &self,
        target: KeyFileTarget<'_>,
        names: &[KeyLocator],
    ) -> Result<(), RemoveAnywayError> {
        platform_files::remove_attempts_anyway(target, names)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        platform_files::is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        platform_files::restrict_to_owner(path)
    }
}
