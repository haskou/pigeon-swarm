// SPDX-License-Identifier: AGPL-3.0-only
//! The one log of files and store calls, and the file-system double that writes it.

use super::fixtures::Profile;
use pigeon_platform::key_files::{
    KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, SiblingFile, StagingPromotion,
    TargetRole,
};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_store::key_files::{FileSystem, PlatformFiles, SupersededName};
use std::cell::Cell;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// One call of the file-system double or of the store double.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Event {
    /// The store was asked whether it is there.
    Available,
    /// The store was asked to remove this name.
    StoreRemove(Vec<u8>),
    /// A file was removed, or its removal was tried.
    FileRemove(TargetRole),
    /// A file was written atomically.
    FileWrite(TargetRole),
    /// A file was created exclusively.
    FileCreate(TargetRole),
    /// An attempt was recorded.
    Record,
    /// These names were retired from the list (none: the sweep of its
    /// temporaries).
    Retire(Vec<Vec<u8>>),
    /// A T1 name was listed with origin `0x02`, with whether the key file and the
    /// locator of kind `0x10` were there at that call.
    Listing { key_file: bool, t1_locator: bool },
}

#[derive(Default, Clone)]
pub(crate) struct Log(Arc<Mutex<Vec<Event>>>);

impl Log {
    pub(crate) fn push(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }

    pub(crate) fn events(&self) -> Vec<Event> {
        self.0.lock().unwrap().clone()
    }

    pub(crate) fn store_calls(&self) -> Vec<Event> {
        self.events()
            .into_iter()
            .filter(|event| matches!(event, Event::Available | Event::StoreRemove(_)))
            .collect()
    }

    pub(crate) fn listed_anything(&self) -> bool {
        self.events()
            .iter()
            .any(|event| matches!(event, Event::Listing { .. }))
    }
}

/// A fault the [`Files`] double injects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The removal of the file of this role fails and removes nothing.
    Remove(TargetRole),
    /// The removal of the key file answers `Ok` and leaves the file (CL10).
    KeyFileRemoveLeavesTheFile,
    /// The listing of a T1 name fails and writes nothing.
    Listing,
    /// Every retire of the list fails and writes nothing.
    Retire,
    /// The read of the locator of kind `0x10` fails.
    T1LocatorRead,
}

/// The real file system that logs every mutation, injects `faults`, and, as a
/// crash, fails every mutation from number `stop_after` on (counted from 0).
pub(crate) struct Files {
    pub(crate) database: PathBuf,
    pub(crate) log: Log,
    pub(crate) faults: Vec<Fault>,
    pub(crate) stop_after: Option<usize>,
    pub(crate) mutations: Cell<usize>,
    pub(crate) reads: Cell<usize>,
}

impl Files {
    pub(crate) fn logging(profile: &Profile, log: &Log) -> Self {
        Self::with(profile, log, &[])
    }

    pub(crate) fn with(profile: &Profile, log: &Log, faults: &[Fault]) -> Self {
        Self {
            database: profile.database.clone(),
            log: log.clone(),
            faults: faults.to_vec(),
            stop_after: None,
            mutations: Cell::new(0),
            reads: Cell::new(0),
        }
    }

    pub(crate) fn stopping_after(profile: &Profile, log: &Log, mutations: usize) -> Self {
        Self {
            stop_after: Some(mutations),
            ..Self::logging(profile, log)
        }
    }

    pub(crate) fn has(&self, fault: Fault) -> bool {
        self.faults.contains(&fault)
    }

    /// Logs `event` and answers whether the mutation goes ahead.
    pub(crate) fn mutation(&self, event: Event, faulted: bool) -> io::Result<()> {
        self.log.push(event);
        let number = self.mutations.get();
        self.mutations.set(number + 1);
        if faulted || self.stop_after.is_some_and(|stop| number >= stop) {
            Err(io::Error::other("a crash before this step"))
        } else {
            Ok(())
        }
    }

    pub(crate) fn sibling(&self, suffix: &str) -> PathBuf {
        let mut path = self.database.as_os_str().to_owned();
        path.push(suffix);
        PathBuf::from(path)
    }
}

impl FileSystem for Files {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.reads.set(self.reads.get() + 1);
        if self.has(Fault::T1LocatorRead) && path == self.sibling(".locator-10").as_path() {
            return Err(ReadError::Io(io::Error::other("an unreadable locator")));
        }
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.mutation(Event::FileWrite(target.role()), false)?;
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.mutation(Event::FileCreate(target.role()), false)?;
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        let role = target.role();
        self.mutation(Event::FileRemove(role), self.has(Fault::Remove(role)))?;
        if role == TargetRole::Sibling(SiblingFile::KeyFile)
            && self.has(Fault::KeyFileRemoveLeavesTheFile)
        {
            return Ok(());
        }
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
        self.mutation(Event::Record, false)?;
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        let logged = names.iter().map(|name| name.bytes().to_vec()).collect();
        self.mutation(Event::Retire(logged), self.has(Fault::Retire))?;
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        let event = Event::Listing {
            key_file: self.sibling(".rootkey").exists(),
            t1_locator: self.sibling(".locator-10").exists(),
        };
        self.mutation(event, self.has(Fault::Listing))?;
        PlatformFiles.record_superseded_name(target, name)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }
}
