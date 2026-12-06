// SPDX-License-Identifier: AGPL-3.0-only
//! The file system that records every step of a write and can fail at a chosen one.

use super::fixtures::t1_locator_path;
use crate::file_doubles::{FileOverrides, forward_file_system};
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_platform::key_files::{
    KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, SiblingFile, StagingPromotion,
    TargetRole,
};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles, SupersededName};
use std::cell::RefCell;
use std::io;
use std::path::{Path, PathBuf};

/// A step of a T1 creation or a kind change the [`Steps`] double can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Record,
    LocatorWrite,
    KeyFileCreate,
    Retire,
    /// The record of a superseded T1 name.
    Superseded,
    /// The rewrite of the key file: step 2 of a kind change.
    KeyFileWrite,
    /// The write of a locator of another kind than `0x10`: step 1 away from T1.
    OtherLocatorWrite,
    /// The removal of the locator of kind `0x10`.
    T1LocatorRemove,
    /// The removal of a locator of another kind.
    OtherLocatorRemove,
}

/// What the [`Steps`] double answers to the second read of the key file in place
/// of the file (case K16): the read of the superseded listing.
#[derive(Debug, Clone)]
pub(crate) enum SecondKeyFileRead {
    NotFound,
    Bytes(Vec<u8>),
}

/// What [`Steps`] saw at the record of a superseded name: the kind of the key
/// file and of its locator as an unlock reads them, and whether locator-10 was
/// there.
pub(crate) type SeenAtRecord = (Option<(u8, Option<u8>)>, bool);

/// The real file system that records the steps of the attempt list and of the
/// T1 files, counts every call, and fails `fails` without doing it (a crash
/// before that step).
pub(crate) struct Steps {
    pub(crate) fails: Option<Step>,
    pub(crate) order: RefCell<Vec<Step>>,
    pub(crate) calls: RefCell<usize>,
    /// The database watched at the record of a superseded name, if any.
    pub(crate) watched: Option<PathBuf>,
    pub(crate) seen_at_record: RefCell<Vec<SeenAtRecord>>,
    pub(crate) second_key_file_read: Option<SecondKeyFileRead>,
    pub(crate) key_file_reads: RefCell<usize>,
    /// Every read of the key file fails (case A9).
    pub(crate) key_file_reads_fail: bool,
}

impl Steps {
    pub(crate) fn recording() -> Self {
        Self {
            fails: None,
            order: RefCell::new(Vec::new()),
            calls: RefCell::new(0),
            watched: None,
            seen_at_record: RefCell::new(Vec::new()),
            second_key_file_read: None,
            key_file_reads: RefCell::new(0),
            key_file_reads_fail: false,
        }
    }

    pub(crate) fn watching(database: &Path) -> Self {
        Self {
            watched: Some(database.to_path_buf()),
            ..Self::recording()
        }
    }

    pub(crate) fn answering_the_second_key_file_read(answer: SecondKeyFileRead) -> Self {
        Self {
            second_key_file_read: Some(answer),
            ..Self::recording()
        }
    }

    /// The steps that write or remove a file of the profile, in order.
    pub(crate) fn writes(&self) -> Vec<Step> {
        self.order()
            .into_iter()
            .filter(|step| !matches!(step, Step::Record | Step::Superseded | Step::Retire))
            .collect()
    }

    pub(crate) fn failing(step: Step) -> Self {
        Self {
            fails: Some(step),
            ..Self::recording()
        }
    }

    pub(crate) fn step(&self, step: Step) -> io::Result<()> {
        self.order.borrow_mut().push(step);
        if self.fails == Some(step) {
            Err(io::Error::other("a crash before this step"))
        } else {
            Ok(())
        }
    }

    pub(crate) fn call(&self) {
        *self.calls.borrow_mut() += 1;
    }

    pub(crate) fn order(&self) -> Vec<Step> {
        self.order.borrow().clone()
    }

    pub(crate) fn calls(&self) -> usize {
        *self.calls.borrow()
    }
}

impl FileOverrides for Steps {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.call();
        if path.to_string_lossy().ends_with(".rootkey") {
            if self.key_file_reads_fail {
                return Err(ReadError::Io(io::Error::other("an unreadable key file")));
            }
            *self.key_file_reads.borrow_mut() += 1;
            if *self.key_file_reads.borrow() == 2 {
                match &self.second_key_file_read {
                    Some(SecondKeyFileRead::NotFound) => return Err(ReadError::NotFound),
                    Some(SecondKeyFileRead::Bytes(bytes)) => return Ok(bytes.clone()),
                    None => {}
                }
            }
        }
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.call();
        match target.role() {
            TargetRole::Sibling(SiblingFile::Locator(0x10)) => self.step(Step::LocatorWrite)?,
            TargetRole::Sibling(SiblingFile::Locator(_)) => self.step(Step::OtherLocatorWrite)?,
            TargetRole::Sibling(SiblingFile::KeyFile) => self.step(Step::KeyFileWrite)?,
            _ => {}
        }
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.call();
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile) {
            self.step(Step::KeyFileCreate)?;
        }
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.call();
        match target.role() {
            TargetRole::Sibling(SiblingFile::Locator(0x10)) => self.step(Step::T1LocatorRemove)?,
            TargetRole::Sibling(SiblingFile::Locator(_)) => self.step(Step::OtherLocatorRemove)?,
            _ => {}
        }
        PlatformFiles.remove(target)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        self.call();
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        self.call();
        self.step(Step::Record)?;
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        self.call();
        self.step(Step::Retire)?;
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        self.call();
        if let Some(database) = &self.watched {
            let read = KeyFiles::with_kdf_cost(database, &PlatformFiles, test_cost::policy())
                .unwrap()
                .read_for_unlock()
                .ok()
                .map(|(key_file, locator)| {
                    (
                        key_file.factor_kind(),
                        locator.map(|locator| locator.kind()),
                    )
                });
            self.seen_at_record
                .borrow_mut()
                .push((read, t1_locator_path(database).exists()));
        }
        self.step(Step::Superseded)?;
        PlatformFiles.record_superseded_name(target, name)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        self.call();
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.call();
        PlatformFiles.restrict_to_owner(path)
    }

    fn is_regular_file(&self, path: &Path) -> io::Result<bool> {
        self.call();
        PlatformFiles.is_regular_file(path)
    }
}

forward_file_system!(Steps);
