// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 item goes with the profile (card PS-963, holder SL-HOLD-PS963-r2 notes
//! 2/7 to 5/7 and 8/7; ADR 0008 section 2.3 rule 7 (d) and section 2.10): the
//! removal of a profile lists the name of its locator of kind `0x10` once the key
//! file is gone and then removes the item through the clean-up of the list; the
//! clearing of an incomplete creation lists the name the same way and asks the
//! store nothing. Cases R1 to R18 and CL1 to CL10 of holder note 5/7, on real
//! files under a real profile lock.
//!
//! The source is a scripted `os-keychain` double: it stands in for the
//! credential store, not for cryptography, answers a scripted availability and
//! scripted removals, and writes every call into the one log the file-system
//! double writes too, so a test reads the order of files and store calls. The
//! wraps of the key files are structurally valid and never opened, as in
//! `tests/it/key_file_attempts.rs`; no Argon2id runs here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;
use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_platform::capability::Presence;
use pigeon_platform::key_files::{
    AttemptList, AttemptOrigin, KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt,
    SiblingFile, StagingPromotion, TargetRole,
};
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    KeyLossReason, NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{
    FileSystem, KEY_FILE_MAX_LEN, KeyFile, KeyFiles, LOCATOR_MAX_LEN, Locator, PlatformFiles,
    ProfileRemoved, SupersededName,
};

// ---- fixtures ----

/// A password-mode wrap naming `kind`, as in `tests/it/key_file_attempts.rs`.
fn wrap_of_kind(kind: u8) -> WrappedRootKey {
    let mode = if kind == 0x20 { 0x03 } else { 0x01 };
    let mut bytes = vec![1, mode, kind, 0, 1, 0x13];
    bytes.extend_from_slice(&262_144_u32.to_le_bytes());
    bytes.extend_from_slice(&3_u32.to_le_bytes());
    bytes.extend_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(&[kind; 16]);
    bytes.extend_from_slice(&[0xaa; 12 + 48]);
    WrappedRootKey::from_bytes(&bytes).unwrap()
}

fn key_file(kind: u8) -> KeyFile {
    KeyFile {
        root_key: wrap_of_kind(kind),
        database_key: WrappedDatabaseKey::from_bytes(&[1; WrappedDatabaseKey::LEN]).unwrap(),
    }
}

/// The name of attempt `byte`: a locator payload of a T1 item.
fn name(byte: u8) -> Vec<u8> {
    vec![byte; 24]
}

fn prepared(byte: u8) -> PreparedLocator {
    PreparedLocator::for_tests(KeyLocator::new(name(byte)))
}

/// A canonical locator file of kind `0x10` naming `name(byte)`.
fn t1_locator_bytes(byte: u8) -> Vec<u8> {
    [vec![1, 0x10], name(byte)].concat()
}

/// The unusable locator files of kind `0x10` of PS-843 D8: above the cap, of
/// another version, of another inner kind, with an empty payload, empty, and
/// bytes that are no locator.
fn unusable_t1_locators() -> Vec<Vec<u8>> {
    let mut oversized = vec![1, 0x10];
    oversized.resize(LOCATOR_MAX_LEN + 1, 7);
    vec![
        oversized,
        vec![2, 0x10, 1, 2, 3],
        vec![1, 0x01, 1, 2, 3],
        vec![1, 0x10],
        Vec::new(),
        b"left by a crash".to_vec(),
    ]
}

/// The `(origin, name)` entries of an attempt list, in order.
type Entries = Vec<(AttemptOrigin, Vec<u8>)>;

/// No entry, no file, no event: what an empty list, an empty directory and a
/// double that saw nothing hold.
const NO_ENTRY: [(AttemptOrigin, Vec<u8>); 0] = [];
const NO_FILE: [(String, Vec<u8>); 0] = [];
const NO_EVENT: [Event; 0] = [];
const NO_NAME: [Vec<u8>; 0] = [];

const ATTEMPT: AttemptOrigin = AttemptOrigin::Attempt;
const SUPERSEDED: AttemptOrigin = AttemptOrigin::SupersededLiveName;

const DELETED: Result<Removal, FactorSourceError> = Ok(Removal::Deleted);
const STALLED: Result<Removal, FactorSourceError> = Err(FactorSourceError::Temporary(
    TemporaryReason::ServiceUnavailable,
));

/// Every reason of a temporary failure (ADR 0008 section 2.3 rule 1).
const TEMPORARY_REASONS: [TemporaryReason; 7] = [
    TemporaryReason::StoreLocked,
    TemporaryReason::Busy,
    TemporaryReason::PermissionDenied,
    TemporaryReason::ServiceUnavailable,
    TemporaryReason::WrongAdapter,
    TemporaryReason::AdapterFault,
    TemporaryReason::Unclassified,
];

/// A profile directory with `profile.db` in it.
struct Profile {
    _directory: tempfile::TempDir,
    database: PathBuf,
}

impl Profile {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        Self {
            _directory: directory,
            database,
        }
    }

    /// A T1 profile from attempt `byte`, through the attempt chain, with an empty
    /// list and no database file: the leftover of a creation, or, with
    /// [`Profile::with_database`], a profile.
    fn t1(byte: u8) -> Self {
        let profile = Self::new();
        let mut lock = profile.lock();
        let files = profile.files(&PlatformFiles);
        let attempt = files.record_attempt(&mut lock, prepared(byte)).unwrap();
        files.create_t1(attempt, &key_file(0x10)).unwrap();
        drop(lock);
        assert_eq!(profile.entries(), NO_ENTRY);
        profile
    }

    /// A T1 profile from attempt `byte` whose entry stays listed because the drop
    /// after both barriers failed (crash point c4 of SL-HOLD-PS967): the entry is
    /// live, with origin `0x01`.
    fn t1_with_a_live_entry(byte: u8) -> Self {
        let profile = Self::new();
        let mut lock = profile.lock();
        let log = Log::default();
        let failing = Files::with(&profile, &log, &[Fault::Retire]);
        let files = profile.files(&failing);
        let attempt = files.record_attempt(&mut lock, prepared(byte)).unwrap();
        files.create_t1(attempt, &key_file(0x10)).unwrap();
        drop(lock);
        assert_eq!(profile.entries(), [(ATTEMPT, name(byte))]);
        profile
    }

    /// A profile of `kind` (T0 or T2) with no list and no database file.
    fn of_kind(kind: u8) -> Self {
        let profile = Self::new();
        let mut lock = profile.lock();
        let locator = (kind != 0x20).then(|| Locator::new(kind, vec![kind; 8]).unwrap());
        profile
            .files(&PlatformFiles)
            .create(&mut lock, &key_file(kind), locator.as_ref())
            .unwrap();
        drop(lock);
        profile
    }

    /// The database file and its sidecars, as a closed profile leaves them.
    fn with_database(self) -> Self {
        std::fs::write(&self.database, b"database").unwrap();
        for suffix in ["-wal", "-shm", "-journal"] {
            self.write(suffix, b"sidecar");
        }
        self
    }

    fn lock(&self) -> ProfileLock {
        ProfileLock::acquire(&self.database).unwrap()
    }

    fn files<'a>(&self, files: &'a dyn FileSystem) -> KeyFiles<'a> {
        KeyFiles::new(&self.database, files).unwrap()
    }

    fn path(&self, suffix: &str) -> PathBuf {
        let mut path = self.database.as_os_str().to_owned();
        path.push(suffix);
        PathBuf::from(path)
    }

    fn read(&self, suffix: &str) -> Option<Vec<u8>> {
        std::fs::read(self.path(suffix)).ok()
    }

    fn write(&self, suffix: &str, bytes: &[u8]) {
        std::fs::write(self.path(suffix), bytes).unwrap();
    }

    /// Records attempts `bytes` through the real file system.
    fn record(&self, bytes: &[u8]) {
        let mut lock = self.lock();
        let files = self.files(&PlatformFiles);
        for byte in bytes {
            drop(files.record_attempt(&mut lock, prepared(*byte)).unwrap());
        }
    }

    /// The `(origin, name)` entries of the list, in order; empty with no list.
    fn entries(&self) -> Entries {
        entries_of(&self.database)
    }

    /// The payload of the locator of kind `0x10`, if it decodes.
    fn t1_locator_payload(&self) -> Option<Vec<u8>> {
        match self.read(".locator-10")?.as_slice() {
            [1, 0x10, payload @ ..] => Some(payload.to_vec()),
            _ => None,
        }
    }

    /// Every file of the directory but the lock sidecar, with its bytes, sorted.
    fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(self.database.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_name() != "profile.db.lock")
            .map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                (name, std::fs::read(entry.path()).unwrap_or_default())
            })
            .collect();
        files.sort();
        files
    }
}

fn entries_of(database: &Path) -> Entries {
    let mut path = database.as_os_str().to_owned();
    path.push(".t1-attempts");
    let Ok(bytes) = std::fs::read(PathBuf::from(path)) else {
        return Vec::new();
    };
    AttemptList::decode(&bytes)
        .unwrap()
        .entries()
        .iter()
        .map(|entry| (entry.origin(), entry.name().bytes().to_vec()))
        .collect()
}

// ---- the one log of files and store calls ----

/// One call of the file-system double or of the store double.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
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
struct Log(Arc<Mutex<Vec<Event>>>);

impl Log {
    fn push(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }

    fn events(&self) -> Vec<Event> {
        self.0.lock().unwrap().clone()
    }

    fn store_calls(&self) -> Vec<Event> {
        self.events()
            .into_iter()
            .filter(|event| matches!(event, Event::Available | Event::StoreRemove(_)))
            .collect()
    }

    fn listed_anything(&self) -> bool {
        self.events()
            .iter()
            .any(|event| matches!(event, Event::Listing { .. }))
    }
}

/// A fault the [`Files`] double injects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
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
struct Files {
    database: PathBuf,
    log: Log,
    faults: Vec<Fault>,
    stop_after: Option<usize>,
    mutations: Cell<usize>,
    reads: Cell<usize>,
}

impl Files {
    fn logging(profile: &Profile, log: &Log) -> Self {
        Self::with(profile, log, &[])
    }

    fn with(profile: &Profile, log: &Log, faults: &[Fault]) -> Self {
        Self {
            database: profile.database.clone(),
            log: log.clone(),
            faults: faults.to_vec(),
            stop_after: None,
            mutations: Cell::new(0),
            reads: Cell::new(0),
        }
    }

    fn stopping_after(profile: &Profile, log: &Log, mutations: usize) -> Self {
        Self {
            stop_after: Some(mutations),
            ..Self::logging(profile, log)
        }
    }

    fn has(&self, fault: Fault) -> bool {
        self.faults.contains(&fault)
    }

    /// Logs `event` and answers whether the mutation goes ahead.
    fn mutation(&self, event: Event, faulted: bool) -> io::Result<()> {
        self.log.push(event);
        let number = self.mutations.get();
        self.mutations.set(number + 1);
        if faulted || self.stop_after.is_some_and(|stop| number >= stop) {
            Err(io::Error::other("a crash before this step"))
        } else {
            Ok(())
        }
    }

    fn sibling(&self, suffix: &str) -> PathBuf {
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

// ---- the scripted store ----

/// A scripted `os-keychain` store (or one of `kind`): it answers `availability`
/// and the scripted removals, and logs every call.
struct Store {
    kind: FactorKind,
    availability: Availability,
    answers: Mutex<VecDeque<Result<Removal, FactorSourceError>>>,
    log: Log,
    kind_asked: Mutex<usize>,
    /// The database whose list is read at each removal, if any.
    watched: Option<PathBuf>,
    seen_at_remove: Mutex<Vec<Entries>>,
}

impl Store {
    fn answering(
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

    fn present(log: &Log, answers: &[Result<Removal, FactorSourceError>]) -> Self {
        Self::answering(log, Availability::Present, answers)
    }

    fn watching(self, profile: &Profile) -> Self {
        Self {
            watched: Some(profile.database.clone()),
            ..self
        }
    }

    fn of_kind(log: &Log, kind: FactorKind) -> Self {
        Self {
            kind,
            ..Self::present(log, &[])
        }
    }

    fn removed(&self) -> Vec<Vec<u8>> {
        self.log
            .events()
            .into_iter()
            .filter_map(|event| match event {
                Event::StoreRemove(name) => Some(name),
                _ => None,
            })
            .collect()
    }

    fn available_asked(&self) -> usize {
        self.log
            .events()
            .iter()
            .filter(|event| **event == Event::Available)
            .count()
    }

    fn kind_asked(&self) -> usize {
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

const KEY_FILE: TargetRole = TargetRole::Sibling(SiblingFile::KeyFile);
const T1_LOCATOR: TargetRole = TargetRole::Sibling(SiblingFile::Locator(0x10));

/// The removals of the database files, the key file and the hardware locators,
/// in the order of the removal.
fn database_key_file_and_hardware_removals() -> Vec<Event> {
    let mut events = vec![Event::FileRemove(TargetRole::Database)];
    for sidecar in [SiblingFile::Wal, SiblingFile::Shm, SiblingFile::Journal] {
        events.push(Event::FileRemove(TargetRole::Sibling(sidecar)));
    }
    events.push(Event::FileRemove(KEY_FILE));
    for kind in 1..=4 {
        events.push(Event::FileRemove(TargetRole::Sibling(
            SiblingFile::Locator(kind),
        )));
    }
    events
}

/// Removes the profile through `files` and `store` under a fresh lock.
fn remove(
    profile: &Profile,
    files: &dyn FileSystem,
    store: &dyn FactorSource,
) -> Result<ProfileRemoved, StoreError> {
    let mut lock = profile.lock();
    profile.files(files).remove_profile(&mut lock, store)
}

/// Clears the profile as an incomplete creation through `files`.
fn clear(profile: &Profile, files: &dyn FileSystem) -> Result<(), StoreError> {
    let mut lock = profile.lock();
    profile.files(files).clear_incomplete_creation(&mut lock)
}

// ---- removal (holder 3/7 H2r, H3r) ----

/// R1, mutants q1, q3, q7, q12 and q27: the store is asked once before the
/// first file operation; the database files, the key file and the hardware
/// locators go; the name is listed with origin `0x02` while the key file is gone
/// and its locator still there; the locator goes; the exact name is removed and
/// retired; nothing is left.
#[test]
fn removing_a_t1_profile_lists_its_name_after_the_key_file_and_then_removes_its_item() {
    let profile = Profile::t1(1).with_database();
    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let store = Store::present(&log, &[DELETED]).watching(&profile);

    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::Complete)
    );

    let mut expected = vec![Event::Available, Event::Retire(Vec::new())];
    expected.extend(database_key_file_and_hardware_removals());
    expected.extend([
        Event::Listing {
            key_file: false,
            t1_locator: true,
        },
        Event::FileRemove(T1_LOCATOR),
        Event::StoreRemove(name(1)),
        Event::Retire(vec![name(1)]),
    ]);
    assert_eq!(log.events(), expected);
    assert_eq!(
        store.seen_at_remove.lock().unwrap().clone(),
        [vec![(SUPERSEDED, name(1))]],
        "listed with origin 0x02 before the store was asked"
    );
    assert_eq!(profile.entries(), NO_ENTRY);
    assert_eq!(profile.snapshot(), NO_FILE);
}

/// R2, mutants q4 and q5: a store that answers `Temporary` refuses the removal,
/// for every reason, with every file and the list byte-equal and no removal
/// asked.
#[test]
fn a_store_that_is_not_ready_refuses_the_removal_with_nothing_written() {
    for reason in TEMPORARY_REASONS {
        let profile = Profile::t1(1).with_database();
        let before = profile.snapshot();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::answering(&log, Availability::Temporary(reason), &[]);

        assert_eq!(
            remove(&profile, &files, &store),
            Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady)),
            "{reason:?}"
        );

        assert_eq!(log.events(), [Event::Available], "{reason:?}");
        assert_eq!(profile.snapshot(), before, "{reason:?}");
    }
}

/// R3 (escape E13): a profile with no locator of kind `0x10` asks the store
/// nothing.
#[test]
fn a_profile_without_a_t1_locator_asks_the_source_nothing() {
    for kind in [0x20, 0x01] {
        let profile = Profile::of_kind(kind).with_database();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::present(&log, &[]);

        assert_eq!(
            remove(&profile, &files, &store),
            Ok(ProfileRemoved::Complete),
            "{kind:#04x}"
        );

        assert_eq!(log.store_calls(), NO_EVENT, "{kind:#04x}");
        assert_eq!(profile.snapshot(), NO_FILE, "{kind:#04x}");
    }
}

/// R4 (pins the residual of card PS-963), mutant q6: with no store present the
/// files still go, the removal of the item fails, and the name stays listed.
#[test]
fn an_absent_store_still_removes_the_files_and_keeps_the_name_listed() {
    for reason in [
        TemporaryReason::ServiceUnavailable,
        TemporaryReason::WrongAdapter,
    ] {
        let profile = Profile::t1(1).with_database();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let answer = Err(FactorSourceError::Temporary(reason));
        let store = Store::answering(&log, Availability::Absent, &[answer]);

        assert_eq!(
            remove(&profile, &files, &store),
            Ok(ProfileRemoved::T1ItemKept),
            "{reason:?}"
        );

        assert_eq!(profile.entries(), [(SUPERSEDED, name(1))], "{reason:?}");
        assert!(profile.read(".rootkey").is_none());
        assert!(!profile.database.exists());
        assert!(profile.read(".locator-10").is_none());
    }
}

/// R5 (pins the residual of card PS-963), mutant q13: a store that answered and
/// then fails the removal (every temporary reason, both key-loss reasons, or a
/// pending absence) keeps the name listed, and the outcome says so.
#[test]
fn a_store_that_fails_after_it_answered_keeps_the_name_listed() {
    let mut answers: Vec<Result<Removal, FactorSourceError>> = TEMPORARY_REASONS
        .into_iter()
        .map(|reason| Err(FactorSourceError::Temporary(reason)))
        .collect();
    answers.extend([
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
        Ok(Removal::AbsentPending),
    ]);
    for answer in answers {
        let profile = Profile::t1(1).with_database();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::present(&log, &[answer]);

        assert_eq!(
            remove(&profile, &files, &store),
            Ok(ProfileRemoved::T1ItemKept),
            "{answer:?}"
        );

        assert_eq!(store.removed(), [name(1)], "{answer:?}");
        assert_eq!(profile.entries(), [(SUPERSEDED, name(1))], "{answer:?}");
        assert!(profile.read(".rootkey").is_none(), "{answer:?}");
        assert!(profile.read(".locator-10").is_none(), "{answer:?}");
    }
}

/// R6 (escape E11), mutant q14: the outcome of the T1 locator outranks a failed
/// hardware locator; a failed hardware locator alone is `LocatorKept`.
#[test]
fn the_t1_outcome_outranks_a_failed_hardware_locator() {
    let hardware = Fault::Remove(TargetRole::Sibling(SiblingFile::Locator(0x01)));

    let profile = Profile::t1(1).with_database();
    let log = Log::default();
    let files = Files::with(&profile, &log, &[hardware]);
    let store = Store::present(&log, &[STALLED]);
    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::T1ItemKept)
    );

    let profile = Profile::of_kind(0x20).with_database();
    profile.write(".locator-10", b"left by a crash");
    let log = Log::default();
    let files = Files::with(&profile, &log, &[hardware]);
    let store = Store::present(&log, &[]);
    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::UnusableT1LocatorKept)
    );

    let profile = Profile::of_kind(0x20).with_database();
    let log = Log::default();
    let files = Files::with(&profile, &log, &[hardware]);
    let store = Store::present(&log, &[]);
    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::LocatorKept)
    );
}

/// R7 (escape E9), mutants q10 and q11: an unusable locator of kind `0x10` asks
/// the store nothing, is not listed, and stays byte for byte after the files
/// went.
#[test]
fn an_unusable_t1_locator_asks_nothing_and_stays_after_the_files_go() {
    for unusable in unusable_t1_locators() {
        let profile = Profile::of_kind(0x20).with_database();
        profile.write(".locator-10", &unusable);
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::present(&log, &[]);
        let shown = &unusable[..unusable.len().min(3)];

        assert_eq!(
            remove(&profile, &files, &store),
            Ok(ProfileRemoved::UnusableT1LocatorKept),
            "{shown:?}"
        );

        assert_eq!(log.store_calls(), NO_EVENT, "{shown:?}");
        assert!(!log.listed_anything(), "{shown:?}");
        assert_eq!(
            profile.snapshot(),
            [("profile.db.locator-10".to_owned(), unusable.clone())],
            "{shown:?}"
        );
    }
}

/// R8, mutant q9: a locator of kind `0x10` that cannot be read stops the removal
/// before anything is written or removed, and the store is not asked.
#[test]
fn a_t1_locator_that_cannot_be_read_stops_the_removal_with_nothing_removed() {
    let profile = Profile::t1(1).with_database();
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::T1LocatorRead]);
    let store = Store::present(&log, &[]);

    assert_eq!(
        remove(&profile, &files, &store),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert_eq!(log.events(), NO_EVENT);
    assert_eq!(profile.snapshot(), before);
}

/// R9 (escape E8), mutant q8: a source of another kind refuses the removal
/// before any read.
#[test]
fn a_source_of_another_kind_refuses_the_removal_before_any_read() {
    for kind in [FactorKind::LinuxTpm, FactorKind::MacosSe, FactorKind::None] {
        let profile = Profile::t1(1).with_database();
        let before = profile.snapshot();
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let store = Store::of_kind(&log, kind);

        assert_eq!(
            remove(&profile, &files, &store),
            Err(StoreError::KeyFile(KeyFileError::KindMismatch)),
            "{kind:?}"
        );

        assert_eq!(files.reads.get(), 0, "{kind:?}: no read");
        assert_eq!(log.events(), NO_EVENT, "{kind:?}");
        assert_eq!(profile.snapshot(), before, "{kind:?}");
    }
}

/// R10 (escape E8): the lock of another database is refused before the source is
/// asked anything, even its kind, and before any read.
#[test]
fn a_lock_of_another_database_asks_the_source_nothing() {
    let profile = Profile::t1(1).with_database();
    let other = Profile::new();
    let mut lock_of_another = other.lock();
    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let store = Store::present(&log, &[]);

    assert_eq!(
        profile
            .files(&files)
            .remove_profile(&mut lock_of_another, &store),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );

    assert_eq!(store.kind_asked(), 0);
    assert_eq!(files.reads.get(), 0);
    assert_eq!(log.events(), NO_EVENT);
}

/// R11 (escape E5): a database file that cannot go keeps the key file and every
/// locator; nothing is listed and the item is not asked for.
#[test]
fn a_failed_database_file_removal_lists_nothing_and_keeps_every_locator() {
    let profile = Profile::t1(1).with_database();
    profile.write(".locator-01", &[1, 0x01, 7]);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Remove(TargetRole::Database)]);
    let store = Store::present(&log, &[]);

    assert_eq!(
        remove(&profile, &files, &store),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert!(!log.listed_anything());
    assert_eq!(store.removed(), NO_NAME);
    assert!(profile.read(".rootkey").is_some());
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
    assert!(profile.read(".locator-01").is_some());
    assert_eq!(profile.entries(), NO_ENTRY);
}

/// R12 (escape E5), mutant q19 at the removal: a key file that cannot go keeps
/// every locator; nothing is listed and the item is not asked for.
#[test]
fn a_failed_key_file_removal_lists_nothing_and_keeps_every_locator() {
    let profile = Profile::t1(1).with_database();
    profile.write(".locator-01", &[1, 0x01, 7]);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Remove(KEY_FILE)]);
    let store = Store::present(&log, &[]);

    assert_eq!(
        remove(&profile, &files, &store),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert!(!log.listed_anything());
    assert_eq!(store.removed(), NO_NAME);
    assert!(!profile.database.exists());
    assert!(profile.read(".rootkey").is_some());
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
    assert!(profile.read(".locator-01").is_some());
}

/// R13 (escape E10): a name that cannot be listed keeps its locator, the item is
/// not asked for, and the outcome reports the kept item.
#[test]
fn a_name_that_cannot_be_listed_keeps_its_locator_and_reports_the_kept_item() {
    let profile = Profile::t1(1).with_database();
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Listing]);
    let store = Store::present(&log, &[]);

    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::T1ItemKept)
    );

    assert_eq!(store.removed(), NO_NAME);
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
    assert_eq!(profile.entries(), NO_ENTRY);
    assert!(profile.read(".rootkey").is_none());
}

/// R14: a listed name whose locator file cannot go still has its item removed and
/// retired; the locator file, which names a removed item, is what is kept.
#[test]
fn a_listed_name_whose_locator_cannot_go_still_has_its_item_removed() {
    let profile = Profile::t1(1).with_database();
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Remove(T1_LOCATOR)]);
    let store = Store::present(&log, &[DELETED]);

    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::LocatorKept)
    );

    assert_eq!(store.removed(), [name(1)]);
    assert_eq!(profile.entries(), NO_ENTRY, "retired");
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
}

/// R15 (pins the residual of card PS-963), mutant q2: a crash after every step of
/// a removal (r0 to r6 of holder note 4/6: none of the later mutations lands)
/// leaves the name in the locator of kind `0x10` or on the list, unless the item
/// was removed and retired.
#[test]
fn the_name_is_on_the_disk_at_every_crash_point_of_a_removal() {
    // The live drop, four database files, the key file, four hardware locators,
    // the listing, the locator of kind 0x10 and the final retire.
    const MUTATIONS: usize = 13;
    for stop in 0..=MUTATIONS {
        let profile = Profile::t1_with_a_live_entry(1).with_database();
        let log = Log::default();
        let files = Files::stopping_after(&profile, &log, stop);
        let store = Store::present(&log, &[DELETED]);

        let removed = remove(&profile, &files, &store);

        let on_the_disk = profile.t1_locator_payload() == Some(name(1))
            || profile
                .entries()
                .iter()
                .any(|(_, listed)| *listed == name(1));
        let gone = stop == MUTATIONS && store.removed() == [name(1)];
        assert!(on_the_disk || gone, "stop {stop}: {removed:?}");
        assert_eq!(
            removed == Ok(ProfileRemoved::Complete),
            stop == MUTATIONS,
            "stop {stop}"
        );
    }
}

/// R16 (pins the residual of card PS-963): a name a removal kept is removed by
/// the clean-up of the next T1 creation at that path, which asks the exact name
/// once; the list then holds the new attempt only.
#[test]
fn a_name_kept_by_a_removal_is_removed_by_the_next_t1_creation_at_that_path() {
    let profile = Profile::t1(1).with_database();
    let log = Log::default();
    let stalled = Store::present(&log, &[STALLED]);
    assert_eq!(
        remove(&profile, &PlatformFiles, &stalled),
        Ok(ProfileRemoved::T1ItemKept)
    );
    assert_eq!(profile.entries(), [(SUPERSEDED, name(1))]);

    let log = Log::default();
    let store = Store::present(&log, &[DELETED]);
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    let report = files.clean_up_attempts(&mut lock, &store).unwrap();
    drop(files.record_attempt(&mut lock, prepared(2)).unwrap());

    assert_eq!(store.removed(), [name(1)]);
    assert_eq!(report.retired, 1);
    assert_eq!(profile.entries(), [(ATTEMPT, name(2))]);
}

/// R17 (extends S11 of SL-HOLD-PS967; escape E8), mutant q15: a pending attempt
/// refuses the removal before the store is asked, also beside a canonical
/// locator of kind `0x10`, and nothing is written.
#[test]
fn a_pending_attempt_refuses_the_removal_with_nothing_asked_or_written() {
    let profile = Profile::of_kind(0x20).with_database();
    profile.write(".locator-10", &t1_locator_bytes(7));
    profile.record(&[1]);
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let store = Store::present(&log, &[]);

    assert_eq!(
        remove(&profile, &files, &store),
        Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))
    );

    assert_eq!(store.available_asked(), 0);
    assert_eq!(log.events(), NO_EVENT);
    assert_eq!(profile.snapshot(), before);
}

/// R18, mutant q16: the live entry of a T1 profile (crash point c4) is dropped
/// only after the store answered: `Temporary` leaves the list byte-equal, and a
/// present store lets the removal drop it, list the name again with origin
/// `0x02`, and remove the item.
#[test]
fn a_live_entry_is_dropped_only_after_the_store_answered() {
    let profile = Profile::t1_with_a_live_entry(1).with_database();
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let locked = Store::answering(
        &log,
        Availability::Temporary(TemporaryReason::StoreLocked),
        &[],
    );
    assert_eq!(
        remove(&profile, &files, &locked),
        Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))
    );
    assert_eq!(log.events(), [Event::Available]);
    assert_eq!(profile.snapshot(), before);

    let log = Log::default();
    let files = Files::logging(&profile, &log);
    let store = Store::present(&log, &[DELETED]).watching(&profile);
    assert_eq!(
        remove(&profile, &files, &store),
        Ok(ProfileRemoved::Complete)
    );
    assert_eq!(
        log.events()[..2],
        [Event::Available, Event::Retire(vec![name(1)])]
    );
    assert_eq!(
        store.seen_at_remove.lock().unwrap().clone(),
        [vec![(SUPERSEDED, name(1))]]
    );
    assert_eq!(profile.entries(), NO_ENTRY);
}

// ---- clearing (holder 3/7 H4r, 7/7 Q2, 8/7 item 3) ----

/// CL1, mutants q1 and q27 at the clearing: the name of a T1 leftover is listed
/// with origin `0x02` once the key file is gone, and only then its locator goes;
/// the clearing has no source to ask.
#[test]
fn clearing_a_t1_leftover_lists_its_name_after_the_key_file_and_then_removes_its_locator() {
    let profile = Profile::t1(1);
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(clear(&profile, &files), Ok(()));

    let mut expected = vec![
        Event::FileRemove(TargetRole::Sibling(SiblingFile::Staging)),
        Event::FileRemove(TargetRole::Sibling(SiblingFile::StagingJournal)),
        Event::FileRemove(KEY_FILE),
    ];
    for kind in 1..=4 {
        expected.push(Event::FileRemove(TargetRole::Sibling(
            SiblingFile::Locator(kind),
        )));
    }
    expected.extend([
        Event::Listing {
            key_file: false,
            t1_locator: true,
        },
        Event::FileRemove(T1_LOCATOR),
    ]);
    assert_eq!(log.events(), expected);
    assert_eq!(profile.entries(), [(SUPERSEDED, name(1))]);
    assert!(profile.read(".locator-10").is_none());
}

/// CL2 (8/7 item 3), mutant q34: a name the list already holds is left as it is,
/// origin `0x01` included, with no write of the list; its locator goes.
#[test]
fn clearing_keeps_a_name_already_listed_as_it_is() {
    let profile = Profile::t1_with_a_live_entry(1);
    let list_before = profile.read(".t1-attempts");
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(clear(&profile, &files), Ok(()));

    assert!(!log.listed_anything());
    assert_eq!(profile.read(".t1-attempts"), list_before);
    assert_eq!(profile.entries(), [(ATTEMPT, name(1))]);
    assert!(profile.read(".locator-10").is_none());
}

/// CL3: a stale locator of kind `0x10` with no key file is listed and goes.
#[test]
fn clearing_a_stale_t1_locator_without_a_key_file_lists_it() {
    let profile = Profile::new();
    profile.write(".locator-10", &t1_locator_bytes(7));

    assert_eq!(clear(&profile, &PlatformFiles), Ok(()));

    assert_eq!(profile.entries(), [(SUPERSEDED, name(7))]);
    assert!(profile.read(".locator-10").is_none());
}

/// CL4 (escape E10): a name that cannot be listed (a full list, a malformed list,
/// a failed write) keeps its locator and the list byte for byte.
#[test]
fn a_clearing_whose_name_cannot_be_listed_keeps_the_locator() {
    for case in 0..3 {
        let profile = Profile::new();
        let mut faults = Vec::new();
        let expected = match case {
            0 => {
                profile.record(&[1, 2, 3, 4, 5, 6, 7, 8]);
                StoreError::KeyFile(KeyFileError::AttemptListFull)
            }
            1 => {
                profile.write(".t1-attempts", &[1, 0]);
                StoreError::KeyFile(KeyFileError::AttemptListMalformed)
            }
            _ => {
                faults.push(Fault::Listing);
                StoreError::Io(io::ErrorKind::Other)
            }
        };
        profile.write(".locator-10", &t1_locator_bytes(9));
        let list_before = profile.read(".t1-attempts");
        let log = Log::default();
        let files = Files::with(&profile, &log, &faults);

        assert_eq!(clear(&profile, &files), Err(expected), "case {case}");

        assert_eq!(profile.read(".t1-attempts"), list_before, "case {case}");
        assert_eq!(
            profile.read(".locator-10"),
            Some(t1_locator_bytes(9)),
            "case {case}"
        );
    }
}

/// CL5 (escape E9): an unusable locator of kind `0x10` in a clearing is not
/// listed and stays byte for byte.
#[test]
fn an_unusable_t1_locator_in_a_clearing_is_not_listed_and_stays() {
    for unusable in unusable_t1_locators() {
        let profile = Profile::of_kind(0x20);
        profile.write(".locator-10", &unusable);
        let log = Log::default();
        let files = Files::logging(&profile, &log);
        let shown = &unusable[..unusable.len().min(3)];

        assert_eq!(
            clear(&profile, &files),
            Err(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
            "{shown:?}"
        );

        assert!(!log.listed_anything(), "{shown:?}");
        assert_eq!(profile.entries(), NO_ENTRY, "{shown:?}");
        assert_eq!(
            profile.read(".locator-10"),
            Some(unusable.clone()),
            "{shown:?}"
        );
    }
}

/// CL6, mutant q18: beside a database file the clearing lists nothing and
/// removes nothing.
#[test]
fn a_clearing_beside_a_database_file_lists_nothing() {
    let profile = Profile::t1(1).with_database();
    let before = profile.snapshot();
    let log = Log::default();
    let files = Files::logging(&profile, &log);

    assert_eq!(clear(&profile, &files), Err(StoreError::DatabaseFile));

    assert_eq!(log.events(), NO_EVENT);
    assert_eq!(profile.snapshot(), before);
}

/// CL7, mutant q19: a key file that cannot be cleared lists nothing and keeps
/// every locator.
#[test]
fn a_key_file_that_cannot_be_cleared_lists_nothing_and_keeps_every_locator() {
    let profile = Profile::t1(1);
    profile.write(".locator-01", &[1, 0x01, 7]);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::Remove(KEY_FILE)]);

    assert_eq!(
        clear(&profile, &files),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert!(!log.listed_anything());
    assert!(profile.read(".rootkey").is_some());
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
    assert!(profile.read(".locator-01").is_some());
    assert_eq!(profile.entries(), NO_ENTRY);
}

/// CL8: the clean-up after a clearing (the store-level shape of PS-959 P3) asks
/// the exact listed name once and retires it.
#[test]
fn the_clean_up_after_a_clearing_removes_the_listed_name() {
    let profile = Profile::t1(1);
    assert_eq!(clear(&profile, &PlatformFiles), Ok(()));
    let log = Log::default();
    let store = Store::present(&log, &[DELETED]);
    let mut lock = profile.lock();

    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &store)
        .unwrap();

    assert_eq!(store.removed(), [name(1)]);
    assert_eq!(report.retired, 1);
    assert_eq!(profile.entries(), NO_ENTRY);
}

/// CL9 (amends S12 of SL-HOLD-PS967), mutant q17: a clearing keeps every other
/// entry in its order and appends only the `0x02` name.
#[test]
fn a_clearing_keeps_every_other_entry_in_order() {
    let profile = Profile::new();
    profile.record(&[2, 3]);
    profile.write(".locator-10", &t1_locator_bytes(1));

    assert_eq!(clear(&profile, &PlatformFiles), Ok(()));

    assert_eq!(
        profile.entries(),
        [
            (ATTEMPT, name(2)),
            (ATTEMPT, name(3)),
            (SUPERSEDED, name(1))
        ]
    );
}

/// CL10, mutant q26: the listing without a key file refuses a key file that is
/// still there (a removal that answered `Ok` and left the file): nothing is
/// listed and the locator stays.
#[test]
fn the_listing_without_a_key_file_refuses_a_key_file_that_is_still_there() {
    let profile = Profile::t1(1);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::KeyFileRemoveLeavesTheFile]);

    assert_eq!(
        clear(&profile, &files),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );

    assert!(!log.listed_anything());
    assert_eq!(profile.entries(), NO_ENTRY);
    assert!(profile.read(".rootkey").is_some());
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
}

/// CL10 second row, mutant q37: a key file above its cap that is still there is
/// a key file too: `AlreadyExists`, nothing listed, the locator kept.
#[test]
fn the_listing_without_a_key_file_refuses_an_oversized_key_file_that_is_still_there() {
    let profile = Profile::t1(1);
    profile.write(".rootkey", &[0; KEY_FILE_MAX_LEN + 1]);
    let log = Log::default();
    let files = Files::with(&profile, &log, &[Fault::KeyFileRemoveLeavesTheFile]);

    assert_eq!(
        clear(&profile, &files),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );

    assert!(!log.listed_anything());
    assert_eq!(profile.entries(), NO_ENTRY);
    assert_eq!(profile.t1_locator_payload(), Some(name(1)));
}
