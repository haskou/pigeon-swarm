// SPDX-License-Identifier: AGPL-3.0-only
//! The store order of a kind change between the kinds without a T1 item (card
//! PS-1319 criteria 2 and 4, holder note SL-HOLD-M15-UNIX): every step is one
//! platform barrier (`write_atomically`, `remove`), and no step runs unless
//! the barrier of the step before it returned. The change from T1 is in
//! `key_file_crashes`.
//!
//! A failed barrier is a file operation that returns an error without
//! happening; the file system records every mutation in call order, so a
//! test sees what ran after it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::io;
use std::path::{Path, PathBuf};

use pigeon_platform::key_files::{
    KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, SiblingFile, StagingPromotion,
    TargetRole,
};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{FileSystem, KeyFiles, KindChanged, PlatformFiles, SupersededName};

use crate::key_files::{Keychain, create, key_file, locator, locator_path, wrap_of_kind};

/// A mutation of the order, by the file it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Barrier {
    Replace(TargetRole),
    Remove(TargetRole),
}

const KEY_FILE: TargetRole = TargetRole::Sibling(SiblingFile::KeyFile);

const fn locator_of(kind: u8) -> TargetRole {
    TargetRole::Sibling(SiblingFile::Locator(kind))
}

/// The factor kind with a locator and no T1 item.
const T0: u8 = 0x01;
/// Password only: no factor and no locator.
const NONE: u8 = 0x20;

/// The real file system that records every replace and removal and fails the
/// one of index `failing` (0-based, in call order) without doing it.
struct RecordingFiles {
    failing: Option<usize>,
    tried: RefCell<Vec<Barrier>>,
}

impl RecordingFiles {
    const fn failing_at(failing: Option<usize>) -> Self {
        Self {
            failing,
            tried: RefCell::new(Vec::new()),
        }
    }

    fn step(&self, barrier: Barrier) -> io::Result<()> {
        let mut tried = self.tried.borrow_mut();
        let index = tried.len();
        tried.push(barrier);
        if self.failing == Some(index) {
            Err(io::Error::other("the barrier failed"))
        } else {
            Ok(())
        }
    }

    fn tried(&self) -> Vec<Barrier> {
        self.tried.borrow().clone()
    }
}

impl FileSystem for RecordingFiles {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.step(Barrier::Replace(target.role()))?;
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.step(Barrier::Remove(target.role()))?;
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
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }
}

/// What a kind change left.
struct Run {
    _directory: tempfile::TempDir,
    database: PathBuf,
    result: Result<KindChanged, StoreError>,
    tried: Vec<Barrier>,
}

impl Run {
    /// The kind of the stored key file, read through the real file system.
    fn stored_kind(&self) -> u8 {
        KeyFiles::new(&self.database, &PlatformFiles)
            .unwrap()
            .read_for_unlock()
            .unwrap()
            .0
            .factor_kind()
    }

    /// Whether the locator of `kind` is on the disk.
    fn has_locator(&self, kind: u8) -> bool {
        locator_path(&self.database, kind).exists()
    }
}

/// A profile of kind `from`, then its change to `to` through a file system
/// that fails the barrier of index `failing`.
fn change(from: u8, to: u8, failing: Option<usize>) -> Run {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let from_locator = (from == T0).then(|| locator(T0));
    create(&database, &key_file(from), from_locator.as_ref()).unwrap();
    let to_locator = (to == T0).then(|| locator(T0));
    let files = RecordingFiles::failing_at(failing);
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let result = KeyFiles::new(&database, &files).unwrap().change_kind(
        &mut lock,
        &wrap_of_kind(to),
        to_locator.as_ref(),
        &Keychain::never_asked(),
    );
    Run {
        _directory: directory,
        database,
        result,
        tried: files.tried(),
    }
}

const FAILED: StoreError = StoreError::Io(io::ErrorKind::Other);

/// Both directions between a factor with a locator and password only: the new
/// locator first, then the new key file (the commit), then the old locator.
#[test]
fn a_kind_change_runs_the_locator_barrier_then_the_wrap_barrier_then_any_removal() {
    let to_t0 = change(NONE, T0, None);
    assert_eq!(to_t0.result, Ok(KindChanged::Complete));
    assert_eq!(
        to_t0.tried,
        [Barrier::Replace(locator_of(T0)), Barrier::Replace(KEY_FILE)]
    );

    let to_none = change(T0, NONE, None);
    assert_eq!(to_none.result, Ok(KindChanged::Complete));
    assert_eq!(
        to_none.tried,
        [Barrier::Replace(KEY_FILE), Barrier::Remove(locator_of(T0))]
    );
    assert!(!to_none.has_locator(T0));
}

/// The old locator goes only after the barrier of the new key file returned:
/// a key file that is not durable keeps the profile on the old kind and its
/// locator, so it still opens.
#[test]
fn a_kind_change_whose_wrap_barrier_fails_removes_no_locator() {
    let run = change(T0, NONE, Some(0));

    assert_eq!(run.result, Err(FAILED));
    assert_eq!(run.tried, [Barrier::Replace(KEY_FILE)]);
    assert_eq!(run.stored_kind(), T0);
    assert!(run.has_locator(T0));
}

/// The new key file is written only after the barrier of its locator
/// returned: a key file whose locator is not durable would open nothing.
#[test]
fn a_kind_change_whose_locator_barrier_fails_writes_no_wrap() {
    let run = change(NONE, T0, Some(0));

    assert_eq!(run.result, Err(FAILED));
    assert_eq!(run.tried, [Barrier::Replace(locator_of(T0))]);
    assert_eq!(run.stored_kind(), NONE);
}

/// After the commit a failed removal is no error: the profile opens under the
/// new kind and the old locator is reported kept (removed at the next unlock).
#[test]
fn a_kind_change_whose_removal_fails_after_the_commit_keeps_the_old_locator() {
    let run = change(T0, NONE, Some(1));

    assert_eq!(run.result, Ok(KindChanged::OldFactorKept));
    assert_eq!(run.stored_kind(), NONE);
    assert!(run.has_locator(T0));
}
