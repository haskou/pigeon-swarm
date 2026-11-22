// SPDX-License-Identifier: AGPL-3.0-only
//! The owner's doubles of the remove-anyway tests: a file system that logs the two
//! writes of a call and can fail either, and a credential store of another kind.
//! Both stand in for the disk or the store, never for cryptography.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::support::Store;
use pigeon_platform::capability::Presence;
use pigeon_platform::key_files::{
    KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, RemoveAnywayError,
    StagingPromotion,
};
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NewKey, PreparedLocator, RawOutput, Removal,
};
use pigeon_store::key_files::{FileSystem, PlatformFiles, SupersededName};
use std::io;
use std::path::Path;
use std::sync::Mutex;

/// One of the two writes of a remove-anyway, with the names it was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Write {
    /// Write A, `FileSystem::retire_attempts`.
    Retire(Vec<Vec<u8>>),
    /// Write B, `FileSystem::remove_attempts_anyway`.
    Drop(Vec<Vec<u8>>),
}

/// The real file system, which logs write A and write B; `retire_fails` makes
/// write A fail with nothing written, and `drop_refused` makes write B answer that
/// error with nothing written.
pub(crate) struct LoggedWrites {
    retire_fails: bool,
    drop_refused: Option<RemoveAnywayError>,
    writes: Mutex<Vec<Write>>,
}

impl LoggedWrites {
    pub(crate) const fn real() -> Self {
        Self::failing(false, None)
    }

    pub(crate) const fn failing(
        retire_fails: bool,
        drop_refused: Option<RemoveAnywayError>,
    ) -> Self {
        Self {
            retire_fails,
            drop_refused,
            writes: Mutex::new(Vec::new()),
        }
    }

    /// The writes asked for, in order.
    pub(crate) fn writes(&self) -> Vec<Write> {
        self.writes.lock().unwrap().clone()
    }

    fn log(&self, write: Write) {
        self.writes.lock().unwrap().push(write);
    }
}

fn bytes_of(names: &[KeyLocator]) -> Vec<Vec<u8>> {
    names.iter().map(|name| name.bytes().to_vec()).collect()
}

impl FileSystem for LoggedWrites {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        PlatformFiles.remove(target)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        self.log(Write::Retire(bytes_of(names)));
        if self.retire_fails {
            return Err(io::Error::other("write A fails"));
        }
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }

    fn remove_attempts_anyway(
        &self,
        target: KeyFileTarget<'_>,
        names: &[KeyLocator],
    ) -> Result<(), RemoveAnywayError> {
        self.log(Write::Drop(bytes_of(names)));
        match self.drop_refused {
            Some(error) => Err(error),
            None => PlatformFiles.remove_attempts_anyway(target, names),
        }
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }
}

/// The scripted store of `support`, reporting a kind other than `os-keychain`.
pub(crate) struct OfAnotherKind(pub(crate) Store);

impl OpenedForTests for OfAnotherKind {}

impl FactorSource for OfAnotherKind {
    fn kind(&self) -> FactorKind {
        FactorKind::LinuxTpm
    }

    fn available(&self) -> Availability {
        self.0.available()
    }

    fn presence(&self, locator: &KeyLocator) -> Presence {
        self.0.presence(locator)
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        self.0.prepare_locator()
    }

    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        self.0.create(key)
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.0.remove(locator)
    }

    fn raw_output(
        &self,
        locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        self.0.raw_output(locator, input, out)
    }
}
