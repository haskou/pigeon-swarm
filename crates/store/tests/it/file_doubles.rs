// SPDX-License-Identifier: AGPL-3.0-only
//! The one forwarding base of the `FileSystem` doubles of these tests, and the one
//! counting double.
//!
//! A double implements [`FileOverrides`] for the methods it changes and calls
//! [`forward_file_system`] once: every other method is the real call of
//! `PlatformFiles`. `remove_attempts_anyway` is the exception: its default is
//! the port's own (`Unsupported`), so a double that does not override it never
//! forgets an attempt, as a hand-written `FileSystem` would not.

use std::cell::Cell;
use std::io;
use std::path::Path;

use pigeon_platform::key_files::{
    KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, RemoveAnywayError,
    StagingPromotion,
};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_store::key_files::{FileSystem, PlatformFiles, SupersededName};

/// The methods of `FileSystem` that a double may change; each default is the real
/// call of `PlatformFiles`, except `remove_attempts_anyway` (see the module doc).
pub(crate) trait FileOverrides {
    /// As `FileSystem::read_bounded`.
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    /// As `FileSystem::write_atomically`.
    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    /// As `FileSystem::create_new_atomically`.
    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    /// As `FileSystem::remove`.
    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        PlatformFiles.remove(target)
    }

    /// As `FileSystem::promote_staging`.
    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    /// As `FileSystem::record_attempt`.
    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        PlatformFiles.record_attempt(target, prepared)
    }

    /// As `FileSystem::retire_attempts`.
    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    /// As `FileSystem::record_superseded_name`.
    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }

    /// As the port default of `FileSystem::remove_attempts_anyway`: `Unsupported`.
    fn remove_attempts_anyway(
        &self,
        _target: KeyFileTarget<'_>,
        _names: &[KeyLocator],
    ) -> Result<(), RemoveAnywayError> {
        Err(RemoveAnywayError::Io(io::ErrorKind::Unsupported))
    }

    /// As `FileSystem::is_owner_only`.
    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    /// As `FileSystem::restrict_to_owner`.
    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    /// As `FileSystem::is_regular_file`.
    fn is_regular_file(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_regular_file(path)
    }
}

/// `impl FileSystem for $double` that hands every method to the
/// [`FileOverrides`] of `$double`.
macro_rules! forward_file_system {
    ($double:ty) => {
        impl pigeon_store::key_files::FileSystem for $double {
            fn read_bounded(
                &self,
                path: &std::path::Path,
                max_len: usize,
            ) -> Result<Vec<u8>, pigeon_platform::key_files::ReadError> {
                $crate::file_doubles::FileOverrides::read_bounded(self, path, max_len)
            }

            fn write_atomically(
                &self,
                target: pigeon_platform::key_files::KeyFileTarget<'_>,
                bytes: &[u8],
            ) -> std::io::Result<()> {
                $crate::file_doubles::FileOverrides::write_atomically(self, target, bytes)
            }

            fn create_new_atomically(
                &self,
                target: pigeon_platform::key_files::KeyFileTarget<'_>,
                bytes: &[u8],
            ) -> std::io::Result<()> {
                $crate::file_doubles::FileOverrides::create_new_atomically(self, target, bytes)
            }

            fn remove(
                &self,
                target: pigeon_platform::key_files::KeyFileTarget<'_>,
            ) -> std::io::Result<()> {
                $crate::file_doubles::FileOverrides::remove(self, target)
            }

            fn promote_staging(
                &self,
                promotion: pigeon_platform::key_files::StagingPromotion<'_>,
            ) -> std::io::Result<()> {
                $crate::file_doubles::FileOverrides::promote_staging(self, promotion)
            }

            fn record_attempt<'lock>(
                &self,
                target: pigeon_platform::key_files::KeyFileTarget<'lock>,
                prepared: pigeon_platform::keystore::PreparedLocator,
            ) -> Result<
                pigeon_platform::key_files::RecordedAttempt<'lock>,
                pigeon_platform::key_files::RecordAttemptError,
            > {
                $crate::file_doubles::FileOverrides::record_attempt(self, target, prepared)
            }

            fn retire_attempts(
                &self,
                target: pigeon_platform::key_files::KeyFileTarget<'_>,
                names: &[pigeon_platform::keystore::KeyLocator],
            ) -> std::io::Result<()> {
                $crate::file_doubles::FileOverrides::retire_attempts(self, target, names)
            }

            fn record_superseded_name(
                &self,
                target: pigeon_platform::key_files::KeyFileTarget<'_>,
                name: pigeon_store::key_files::SupersededName,
            ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
                $crate::file_doubles::FileOverrides::record_superseded_name(self, target, name)
            }

            fn remove_attempts_anyway(
                &self,
                target: pigeon_platform::key_files::KeyFileTarget<'_>,
                names: &[pigeon_platform::keystore::KeyLocator],
            ) -> Result<(), pigeon_platform::key_files::RemoveAnywayError> {
                $crate::file_doubles::FileOverrides::remove_attempts_anyway(self, target, names)
            }

            fn is_owner_only(&self, path: &std::path::Path) -> std::io::Result<bool> {
                $crate::file_doubles::FileOverrides::is_owner_only(self, path)
            }

            fn restrict_to_owner(&self, path: &std::path::Path) -> std::io::Result<()> {
                $crate::file_doubles::FileOverrides::restrict_to_owner(self, path)
            }

            fn is_regular_file(&self, path: &std::path::Path) -> std::io::Result<bool> {
                $crate::file_doubles::FileOverrides::is_regular_file(self, path)
            }
        }
    };
}

pub(crate) use forward_file_system;

/// The real file system, counting every call of every operation, reads
/// included: a refusal "before any read, write or remove" leaves `calls` at
/// zero. Removals and promotions of the staging database are counted on their
/// own too, so a refusal after the look at the database path can show that the
/// rename or the removal was never asked.
#[derive(Default)]
pub(crate) struct CountingFiles {
    pub(crate) calls: Cell<usize>,
    pub(crate) removals: Cell<usize>,
    pub(crate) promotions: Cell<usize>,
}

impl CountingFiles {
    fn count(&self) {
        self.calls.set(self.calls.get() + 1);
    }
}

impl FileOverrides for CountingFiles {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.count();
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.count();
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.count();
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.count();
        self.removals.set(self.removals.get() + 1);
        PlatformFiles.remove(target)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        self.count();
        self.promotions.set(self.promotions.get() + 1);
        PlatformFiles.promote_staging(promotion)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        self.count();
        PlatformFiles.record_superseded_name(target, name)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        self.count();
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.count();
        PlatformFiles.restrict_to_owner(path)
    }

    fn is_regular_file(&self, path: &Path) -> io::Result<bool> {
        self.count();
        PlatformFiles.is_regular_file(path)
    }
}

forward_file_system!(CountingFiles);
