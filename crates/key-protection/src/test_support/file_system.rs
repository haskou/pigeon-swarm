// SPDX-License-Identifier: AGPL-3.0-only
//! The one forwarding `FileSystem` of the tests of this crate and of its dependent:
//! [`Forwarding`] passes every call to [`PlatformFiles`] unless its
//! [`FileOverrides`] changes that method, so a test double states only the method
//! it fails, records or pauses.
//!
//! The two methods that the port gives a default body (`remove_attempts_anyway`,
//! `is_regular_file`) are not forwarded: a double keeps that default, as it would
//! as a hand-written implementation.

use std::io;
use std::ops::Deref;
use std::path::Path;

use pigeon_platform::key_files::{
    KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, StagingPromotion,
};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_store::key_files::{FileSystem, PlatformFiles, SupersededName};

/// The methods of [`FileSystem`] that a test double may change; each default is the
/// real call of [`PlatformFiles`].
pub trait FileOverrides {
    /// As [`FileSystem::read_bounded`].
    ///
    /// # Errors
    /// Those of the method of the port.
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    /// As [`FileSystem::write_atomically`].
    ///
    /// # Errors
    /// Those of the method of the port.
    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    /// As [`FileSystem::create_new_atomically`].
    ///
    /// # Errors
    /// Those of the method of the port.
    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    /// As [`FileSystem::remove`].
    ///
    /// # Errors
    /// Those of the method of the port.
    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        PlatformFiles.remove(target)
    }

    /// As [`FileSystem::promote_staging`].
    ///
    /// # Errors
    /// Those of the method of the port.
    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    /// As [`FileSystem::record_attempt`].
    ///
    /// # Errors
    /// Those of the method of the port.
    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        PlatformFiles.record_attempt(target, prepared)
    }

    /// As [`FileSystem::retire_attempts`].
    ///
    /// # Errors
    /// Those of the method of the port.
    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    /// As [`FileSystem::record_superseded_name`].
    ///
    /// # Errors
    /// Those of the method of the port.
    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }

    /// As [`FileSystem::is_owner_only`].
    ///
    /// # Errors
    /// Those of the method of the port.
    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    /// As [`FileSystem::restrict_to_owner`].
    ///
    /// # Errors
    /// Those of the method of the port.
    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }
}

/// The real file system with the changes of `O`; the fields of `O` are reached
/// through `Deref`.
pub struct Forwarding<O>(pub O);

impl<O> Deref for Forwarding<O> {
    type Target = O;

    fn deref(&self) -> &O {
        &self.0
    }
}

impl<O: FileOverrides> FileSystem for Forwarding<O> {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.0.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.0.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.0.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.0.remove(target)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        self.0.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        self.0.record_attempt(target, prepared)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        self.0.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        self.0.record_superseded_name(target, name)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        self.0.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.0.restrict_to_owner(path)
    }
}
