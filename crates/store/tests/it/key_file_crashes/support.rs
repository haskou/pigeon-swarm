// SPDX-License-Identifier: AGPL-3.0-only
//! The crash harness the sections share: the file system that crashes at a
//! chosen operation, the orders and the profile directory.

use std::cell::RefCell;
use std::io;
use std::path::{Path, PathBuf};

use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_platform::key_files::{
    KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, SiblingFile, StagingPromotion,
    TargetRole,
};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{FileSystem, PlatformFiles, SupersededName};

use crate::key_files::{directory_listing, wrap_of_kind};

/// Where the crash of a run falls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Crash {
    /// The file operation of this index (0-based, in call order) fails without
    /// happening, and the test asserts that no other one follows it.
    Before(usize),
    /// Every file operation happens: the run that completes.
    Never,
}

/// A file operation of the order of ADR 0008 section 2.10, by the file it
/// changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
    Replace(TargetRole),
    CreateNew(TargetRole),
    Remove(TargetRole),
    RestrictToOwner,
}

pub(super) const KEY_FILE: TargetRole = TargetRole::Sibling(SiblingFile::KeyFile);

pub(super) const fn locator_of(kind: u8) -> TargetRole {
    TargetRole::Sibling(SiblingFile::Locator(kind))
}

/// The real file system, except at the crash: every mutation of a key file, a
/// locator or a mode is recorded in call order, and the one at the crash
/// fails without happening. The writes of the attempt list and the promotion
/// of the staging database pass through uncounted (see the module
/// documentation).
pub(super) struct CrashingFiles {
    crash: Crash,
    attempted: RefCell<Vec<Operation>>,
}

impl CrashingFiles {
    pub(super) const fn new(crash: Crash) -> Self {
        Self {
            crash,
            attempted: RefCell::new(Vec::new()),
        }
    }

    /// Every operation the run tried, the crashed one included.
    pub(super) fn attempted(&self) -> Vec<Operation> {
        self.attempted.borrow().clone()
    }

    fn step(&self, operation: Operation) -> io::Result<()> {
        let mut attempted = self.attempted.borrow_mut();
        let index = attempted.len();
        attempted.push(operation);
        if self.crash == Crash::Before(index) {
            Err(io::Error::other("simulated crash"))
        } else {
            Ok(())
        }
    }
}

impl FileSystem for CrashingFiles {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.step(Operation::Replace(target.role()))?;
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.step(Operation::CreateNew(target.role()))?;
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.step(Operation::Remove(target.role()))?;
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.step(Operation::RestrictToOwner)?;
        PlatformFiles.restrict_to_owner(path)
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
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// The crash every step of an order of `steps` operations can take, then the
/// run that completes.
pub(super) fn every_crash(steps: usize) -> impl Iterator<Item = Crash> {
    (0..steps).map(Crash::Before).chain([Crash::Never])
}

/// The operations a run with `crash` tried, out of the full `order`: the
/// prefix up to the crashed one; nothing follows a crash.
pub(super) fn tried_until(crash: Crash, order: &[Operation]) -> Vec<Operation> {
    match crash {
        Crash::Before(index) => order[..=index].to_vec(),
        Crash::Never => order.to_vec(),
    }
}

/// The error a crash returns: the I/O error of the failed operation.
pub(super) const CRASH_ERROR: StoreError = StoreError::Io(io::ErrorKind::Other);

/// An empty profile directory and the database path in it.
pub(super) fn profile_directory() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    (directory, database)
}

/// The entries of the profile directory beside the lock sidecar, which the
/// lock of every run leaves.
pub(super) fn files_beside_the_lock(directory: &Path) -> Vec<String> {
    directory_listing(directory)
        .into_iter()
        .filter(|name| name != "profile.db.lock")
        .collect()
}

/// A wrap of `kind` that differs from `wrap_of_kind(kind)` in its sealed bytes
/// only: the re-wrap of the same factor under another password.
pub(super) fn another_wrap_of_kind(kind: u8) -> WrappedRootKey {
    let mut bytes = wrap_of_kind(kind).to_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    WrappedRootKey::from_bytes(&bytes).unwrap()
}
