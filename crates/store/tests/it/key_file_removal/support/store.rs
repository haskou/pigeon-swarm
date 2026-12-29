// SPDX-License-Identifier: AGPL-3.0-only
//! The scripted `os-keychain` double that writes every call into the one log.

use super::fixtures::{Entries, Profile, entries_of};
use super::log::{Event, Log};
use pigeon_platform::capability::Presence;
use pigeon_platform::key_files::{SiblingFile, TargetRole};
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NewKey, PreparedLocator, RawOutput, Removal,
};
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{FileSystem, ProfileRemoved};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;

/// A scripted `os-keychain` store (or one of `kind`): it answers `availability`
/// and the scripted removals, and logs every call.
pub(crate) struct Store {
    pub(crate) kind: FactorKind,
    pub(crate) availability: Availability,
    pub(crate) answers: Mutex<VecDeque<Result<Removal, FactorSourceError>>>,
    pub(crate) log: Log,
    pub(crate) kind_asked: Mutex<usize>,
    /// The database whose list is read at each removal, if any.
    pub(crate) watched: Option<PathBuf>,
    pub(crate) seen_at_remove: Mutex<Vec<Entries>>,
}

impl Store {
    pub(crate) fn answering(
        log: &Log,
        availability: Availability,
        answers: &[Result<Removal, FactorSourceError>],
    ) -> Self {
        Self {
            kind: FactorKind::OsKeychain,
            availability,
            answers: Mutex::new(answers.iter().copied().collect()),
            log: log.clone(),
            kind_asked: Mutex::new(0),
            watched: None,
            seen_at_remove: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn present(log: &Log, answers: &[Result<Removal, FactorSourceError>]) -> Self {
        Self::answering(log, Availability::Present, answers)
    }

    pub(crate) fn watching(self, profile: &Profile) -> Self {
        Self {
            watched: Some(profile.database.clone()),
            ..self
        }
    }

    pub(crate) fn of_kind(log: &Log, kind: FactorKind) -> Self {
        Self {
            kind,
            ..Self::present(log, &[])
        }
    }

    pub(crate) fn removed(&self) -> Vec<Vec<u8>> {
        self.log
            .events()
            .into_iter()
            .filter_map(|event| match event {
                Event::StoreRemove(name) => Some(name),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn available_asked(&self) -> usize {
        self.log
            .events()
            .iter()
            .filter(|event| **event == Event::Available)
            .count()
    }

    pub(crate) fn kind_asked(&self) -> usize {
        *self.kind_asked.lock().unwrap()
    }
}

impl OpenedForTests for Store {}

impl FactorSource for Store {
    fn kind(&self) -> FactorKind {
        *self.kind_asked.lock().unwrap() += 1;
        self.kind
    }

    fn available(&self) -> Availability {
        self.log.push(Event::Available);
        self.availability
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        panic!("a removal never prepares a name");
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("a removal never creates an item");
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.log.push(Event::StoreRemove(locator.bytes().to_vec()));
        if let Some(database) = &self.watched {
            self.seen_at_remove
                .lock()
                .unwrap()
                .push(entries_of(database));
        }
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("a scripted answer")
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        panic!("a removal never reads a value");
    }
}

pub(crate) const KEY_FILE: TargetRole = TargetRole::Sibling(SiblingFile::KeyFile);
pub(crate) const T1_LOCATOR: TargetRole = TargetRole::Sibling(SiblingFile::Locator(0x10));

/// The removals of the database files, the key file, the hardware locators and the
/// mark of a question to the chip, in the order of the removal.
pub(crate) fn database_key_file_and_hardware_removals() -> Vec<Event> {
    let mut events = vec![Event::FileRemove(TargetRole::Database)];
    for sidecar in [SiblingFile::Wal, SiblingFile::Shm, SiblingFile::Journal] {
        events.push(Event::FileRemove(TargetRole::Sibling(sidecar)));
    }
    events.push(Event::FileRemove(KEY_FILE));
    for kind in 2..=5 {
        events.push(Event::FileRemove(TargetRole::Sibling(
            SiblingFile::Locator(kind),
        )));
    }
    events.push(Event::FileRemove(TargetRole::Sibling(
        SiblingFile::ChipAsked,
    )));
    events
}

/// Removes the profile through `files` and `store` under a fresh lock.
pub(crate) fn remove(
    profile: &Profile,
    files: &dyn FileSystem,
    store: &dyn FactorSource,
) -> Result<ProfileRemoved, StoreError> {
    let mut lock = profile.lock();
    profile.files(files).remove_profile(&mut lock, store)
}

/// Leaves the staging database `<db>.creating` and its journal beside the files
/// of `profile`, as a creation that stopped before its rename leaves them: the
/// proof that a key file beside them is the leftover of a creation (spec section
/// 3.15.7, "Lifetime"), without which a clearing removes nothing.
pub(crate) fn leave_staging(profile: &Profile) {
    profile.write(".creating", b"a half-written database");
    profile.write(".creating-journal", b"its journal");
}

/// Clears the profile as an incomplete creation through `files`.
pub(crate) fn clear(profile: &Profile, files: &dyn FileSystem) -> Result<(), StoreError> {
    let mut lock = profile.lock();
    profile.files(files).clear_incomplete_creation(&mut lock)
}
