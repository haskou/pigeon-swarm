// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 attempt list of a profile (card PS-967, holder SL-HOLD-PS967 notes 3/6
//! to 5/6 and 7/6, ruling 8/6; ADR 0008 section 2.10): recording, the T1
//! creation from an attempt, the clean-up and its live rule, and the removal
//! refusal, on real files under a real profile lock.
//!
//! The source of the clean-up is a scripted `os-keychain` double: it stands in
//! for the credential store, not for cryptography, records every name it is
//! asked to remove and answers a scripted outcome. The wraps of the fixtures are
//! structurally valid and never opened, as in `tests/it/key_files.rs`.
//!
//! The move onto T1 (card PS-973, holder SL-HOLD-PS973 5/7 cases S1 to S4) takes
//! the token of a real re-wrap: a real password-only key file (Argon2id at the
//! test cost of ADR 0002 section 2.3, AES-256-GCM) re-wrapped by `pigeon-crypto`
//! through a T1 store kept in memory, which stands in for the OS credential
//! store, not for cryptography. The key files are read back with
//! `KeyFiles::with_kdf_cost` and the test cost, so they run outside the
//! `argon2-heavy` nextest group.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::kdf::{RamPolicy, UnlockBudget};
use pigeon_crypto::local_protection::database_key::{
    WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::factor_modes::os_keychain::{
    ExistingRootKeyT1Wrap, rewrap_onto_os_keychain,
};
use pigeon_crypto::local_protection::factor_modes::{FactorAccess, unlock_with_factor};
use pigeon_crypto::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, WrappedRootKey, change_password,
    create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_platform::capability::Presence;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::key_files::{
    AttemptOrigin, KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, SiblingFile,
    StagingPromotion, TargetRole,
};
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    KeyLossReason, NewKey, PreparedLocator, RawOutput, Removal, T1Value, TemporaryReason,
};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{
    CleanUpReport, FileSystem, KeyFile, KeyFiles, KindChanged, LOCATOR_MAX_LEN, Locator,
    PlatformFiles, ProfileRemoved, SupersededName,
};

// ---- fixtures ----

/// A password-mode wrap naming `kind`, as in `tests/it/key_files.rs`.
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

/// No name: what an empty list holds, and what a source that was asked nothing
/// recorded.
const NONE: [Vec<u8>; 0] = [];

/// The name of attempt `byte`: a locator payload of a T1 item.
fn name(byte: u8) -> KeyLocator {
    KeyLocator::new(vec![byte; 24])
}

fn prepared(byte: u8) -> PreparedLocator {
    PreparedLocator::for_tests(name(byte))
}

fn sibling(database: &Path, suffix: &str) -> PathBuf {
    let mut path = database.as_os_str().to_owned();
    path.push(suffix);
    PathBuf::from(path)
}

fn list_path(database: &Path) -> PathBuf {
    sibling(database, ".t1-attempts")
}

fn key_file_path(database: &Path) -> PathBuf {
    sibling(database, ".rootkey")
}

fn t1_locator_path(database: &Path) -> PathBuf {
    sibling(database, ".locator-10")
}

/// The names the list of `database` holds, in order; empty when there is none.
fn listed(database: &Path) -> Vec<Vec<u8>> {
    let Ok(bytes) = std::fs::read(list_path(database)) else {
        return Vec::new();
    };
    pigeon_platform::key_files::AttemptList::decode(&bytes)
        .unwrap()
        .entries()
        .iter()
        .map(|entry| entry.name().bytes().to_vec())
        .collect()
}

/// A profile directory with `profile.db` in it (no file yet).
struct Profile {
    directory: tempfile::TempDir,
    database: PathBuf,
}

impl Profile {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        Self {
            directory,
            database,
        }
    }

    fn lock(&self) -> ProfileLock {
        ProfileLock::acquire(&self.database).unwrap()
    }

    fn files<'a>(&self, files: &'a dyn FileSystem) -> KeyFiles<'a> {
        KeyFiles::with_kdf_cost(&self.database, files, test_cost::policy()).unwrap()
    }

    /// Records attempts `bytes` through the real file system.
    fn record(&self, bytes: &[u8]) {
        let mut lock = self.lock();
        let files = self.files(&PlatformFiles);
        for byte in bytes {
            drop(files.record_attempt(&mut lock, prepared(*byte)).unwrap());
        }
    }

    /// A T1 profile from attempt `byte` whose entry stays listed because the
    /// drop after both barriers failed (crash point c4): the entry is live.
    fn t1_profile_with_a_live_entry(&self, byte: u8) {
        let mut lock = self.lock();
        let steps = Steps::failing(Step::Retire);
        let files = self.files(&steps);
        let attempt = files.record_attempt(&mut lock, prepared(byte)).unwrap();
        files.create_t1(attempt, &key_file(0x10)).unwrap();
        assert_eq!(listed(&self.database), [name(byte).bytes()]);
    }

    fn read(&self, suffix: &str) -> Option<Vec<u8>> {
        std::fs::read(sibling(&self.database, suffix)).ok()
    }
}

// ---- the scripted source ----

/// A scripted `os-keychain` store (or one of `kind`) for the clean-up.
struct ScriptedSource {
    kind: FactorKind,
    answers: Mutex<VecDeque<Result<Removal, FactorSourceError>>>,
    asked: Mutex<Vec<Vec<u8>>>,
    kind_asked: Mutex<usize>,
}

impl ScriptedSource {
    fn answering(answers: &[Result<Removal, FactorSourceError>]) -> Self {
        Self {
            kind: FactorKind::OsKeychain,
            answers: Mutex::new(answers.iter().copied().collect()),
            asked: Mutex::new(Vec::new()),
            kind_asked: Mutex::new(0),
        }
    }

    /// How often the source was asked its kind (card PS-843, case K7: a kind
    /// change between other kinds asks the source nothing, not even that).
    fn kind_asked(&self) -> usize {
        *self.kind_asked.lock().unwrap()
    }

    fn of_kind(kind: FactorKind) -> Self {
        Self {
            kind,
            ..Self::answering(&[])
        }
    }

    fn asked(&self) -> Vec<Vec<u8>> {
        self.asked.lock().unwrap().clone()
    }
}

impl OpenedForTests for ScriptedSource {}

impl FactorSource for ScriptedSource {
    fn kind(&self) -> FactorKind {
        *self.kind_asked.lock().unwrap() += 1;
        self.kind
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        panic!("the clean-up never prepares a name");
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("the clean-up never creates an item");
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.asked.lock().unwrap().push(locator.bytes().to_vec());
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
        panic!("the clean-up never reads a value");
    }
}

const DELETED: Result<Removal, FactorSourceError> = Ok(Removal::Deleted);
const PENDING: Result<Removal, FactorSourceError> = Ok(Removal::AbsentPending);
const STALLED: Result<Removal, FactorSourceError> = Err(FactorSourceError::Temporary(
    TemporaryReason::ServiceUnavailable,
));

// ---- the step-recording file system ----

/// A step of a T1 creation or a kind change the [`Steps`] double can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Record,
    LocatorWrite,
    KeyFileCreate,
    Retire,
    /// The record of a superseded T1 name (card PS-843).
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
/// of the file (card PS-843, case K16): the read of the superseded listing.
#[derive(Debug, Clone)]
enum SecondKeyFileRead {
    NotFound,
    Bytes(Vec<u8>),
}

/// What [`Steps`] saw at the record of a superseded name: the kind of the key
/// file and of its locator as an unlock reads them, and whether locator-10 was
/// there.
type SeenAtRecord = (Option<(u8, Option<u8>)>, bool);

/// The real file system that records the steps of the attempt list and of the
/// T1 files, counts every call, and fails `fails` without doing it (a crash
/// before that step).
struct Steps {
    fails: Option<Step>,
    order: RefCell<Vec<Step>>,
    calls: RefCell<usize>,
    /// The database watched at the record of a superseded name, if any.
    watched: Option<PathBuf>,
    seen_at_record: RefCell<Vec<SeenAtRecord>>,
    second_key_file_read: Option<SecondKeyFileRead>,
    key_file_reads: RefCell<usize>,
    /// Every read of the key file fails (card PS-963, case A9).
    key_file_reads_fail: bool,
}

impl Steps {
    fn recording() -> Self {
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

    fn watching(database: &Path) -> Self {
        Self {
            watched: Some(database.to_path_buf()),
            ..Self::recording()
        }
    }

    fn answering_the_second_key_file_read(answer: SecondKeyFileRead) -> Self {
        Self {
            second_key_file_read: Some(answer),
            ..Self::recording()
        }
    }

    /// The steps that write or remove a file of the profile, in order.
    fn writes(&self) -> Vec<Step> {
        self.order()
            .into_iter()
            .filter(|step| !matches!(step, Step::Record | Step::Superseded | Step::Retire))
            .collect()
    }

    fn failing(step: Step) -> Self {
        Self {
            fails: Some(step),
            ..Self::recording()
        }
    }

    fn step(&self, step: Step) -> io::Result<()> {
        self.order.borrow_mut().push(step);
        if self.fails == Some(step) {
            Err(io::Error::other("a crash before this step"))
        } else {
            Ok(())
        }
    }

    fn call(&self) {
        *self.calls.borrow_mut() += 1;
    }

    fn order(&self) -> Vec<Step> {
        self.order.borrow().clone()
    }

    fn calls(&self) -> usize {
        *self.calls.borrow()
    }
}

impl FileSystem for Steps {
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

// ---- recording and creating ----

/// S1, mutant m17: the entry goes only after the locator and the key file are
/// written, and a failure at either keeps it.
#[test]
fn a_t1_creation_drops_its_entry_only_after_both_barriers() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let steps = Steps::recording();
    let files = profile.files(&steps);

    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    assert_eq!(
        attempt.locator().bytes(),
        name(1).bytes(),
        "the token owns the name"
    );
    files.create_t1(attempt, &key_file(0x10)).unwrap();

    assert_eq!(
        steps.order(),
        [
            Step::Record,
            Step::LocatorWrite,
            Step::KeyFileCreate,
            Step::Retire
        ]
    );
    assert_eq!(listed(&profile.database), NONE);
    let (read, locator) = files.read_for_unlock().unwrap();
    assert_eq!(read.factor_kind(), 0x10);
    assert_eq!(locator.unwrap().payload(), name(1).bytes());

    for failing in [Step::LocatorWrite, Step::KeyFileCreate] {
        let profile = Profile::new();
        let mut lock = profile.lock();
        let steps = Steps::failing(failing);
        let files = profile.files(&steps);
        let attempt = files.record_attempt(&mut lock, prepared(2)).unwrap();

        assert!(files.create_t1(attempt, &key_file(0x10)).is_err());

        assert_eq!(listed(&profile.database), [name(2).bytes()], "{failing:?}");
        assert!(!steps.order().contains(&Step::Retire), "{failing:?}");
        assert!(profile.read(".rootkey").is_none(), "{failing:?}");
    }
}

/// S2, mutant m18: no T1 locator is written without a recorded attempt.
#[test]
fn a_bare_t1_locator_is_refused_by_create_and_change_kind() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    let t1_locator = Locator::new(0x10, name(1).bytes().to_vec()).unwrap();

    assert_eq!(
        files.create(&mut lock, &key_file(0x10), Some(&t1_locator)),
        Err(StoreError::KeyFile(KeyFileError::T1LocatorNeedsAnAttempt))
    );
    assert!(profile.read(".rootkey").is_none());
    assert!(profile.read(".locator-10").is_none());

    files.create(&mut lock, &key_file(0x20), None).unwrap();
    let before = profile.read(".rootkey");
    assert_eq!(
        files.change_kind(
            &mut lock,
            &wrap_of_kind(0x10),
            Some(&t1_locator),
            &ScriptedSource::answering(&[])
        ),
        Err(StoreError::KeyFile(KeyFileError::T1LocatorNeedsAnAttempt))
    );
    assert_eq!(profile.read(".rootkey"), before);
    assert!(profile.read(".locator-10").is_none());
}

/// Criterion 2: a full list makes a new set-up a temporary failure.
#[test]
fn a_full_list_refuses_a_ninth_attempt_with_nothing_written() {
    let profile = Profile::new();
    profile.record(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let before = profile.read(".t1-attempts");
    let mut lock = profile.lock();

    let refused = profile
        .files(&PlatformFiles)
        .record_attempt(&mut lock, prepared(9))
        .err();

    assert_eq!(
        refused,
        Some(StoreError::KeyFile(KeyFileError::AttemptListFull))
    );
    assert_eq!(profile.read(".t1-attempts"), before);
}

// ---- the clean-up ----

/// S3, mutant m20.
#[test]
fn a_clean_up_removes_only_listed_names() {
    let profile = Profile::new();
    profile.record(&[1, 2]);
    let source = ScriptedSource::answering(&[DELETED, DELETED]);
    let mut lock = profile.lock();

    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &source)
        .unwrap();

    assert_eq!(source.asked(), [name(1).bytes(), name(2).bytes()]);
    assert_eq!(
        report,
        CleanUpReport {
            retired: 2,
            ..CleanUpReport::default()
        }
    );
    assert!(!list_path(&profile.database).exists());
}

/// S4, mutant m11: the live name is never asked for, and its entry goes.
#[test]
fn a_clean_up_never_removes_the_live_locator_name() {
    let profile = Profile::new();
    profile.t1_profile_with_a_live_entry(1);
    profile.record(&[2]);
    let source = ScriptedSource::answering(&[DELETED]);
    let mut lock = profile.lock();

    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &source)
        .unwrap();

    assert_eq!(source.asked(), [name(2).bytes()]);
    assert_eq!((report.retired, report.dropped_live), (1, 1));
    assert!(!list_path(&profile.database).exists());
    assert!(
        profile.read(".locator-10").is_some(),
        "the live locator stays"
    );
}

/// S5, mutant m12: under a header of another kind, a listed name in locator-10
/// is a stray, and its item is removed.
#[test]
fn a_listed_name_held_by_a_stray_locator_under_another_header_kind_is_removed() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    files
        .create(
            &mut lock,
            &key_file(0x01),
            Some(&Locator::new(0x01, vec![7; 8]).unwrap()),
        )
        .unwrap();
    drop(lock);
    profile.record(&[1]);
    let mut stray = vec![1, 0x10];
    stray.extend_from_slice(name(1).bytes());
    std::fs::write(t1_locator_path(&profile.database), stray).unwrap();
    let source = ScriptedSource::answering(&[DELETED]);
    let mut lock = profile.lock();

    files.clean_up_attempts(&mut lock, &source).unwrap();

    assert_eq!(source.asked(), [name(1).bytes()]);
    assert_eq!(listed(&profile.database), NONE);
}

/// What S6 does to a T1 profile with a live entry before its clean-up.
#[derive(Debug)]
enum UnknownLiveState {
    /// A key file that does not decode.
    UndecodableKeyFile,
    /// A header of kind 0x10 and a locator-10 that does not decode.
    UndecodableLocator,
    /// A header of kind 0x10 and no locator-10 (review SL-PS967 item 2).
    NoLocator,
    /// A header of kind 0x10 and a locator-10 above its cap (review SL-PS967
    /// item 2).
    OversizedLocator,
}

/// S6, mutants m13 and sl2: a key file that does not decode, or a header of
/// kind 0x10 whose locator is unusable (undecodable, absent or oversized), is an
/// unknown live state: nothing is asked or removed.
#[test]
fn a_clean_up_removes_nothing_when_the_live_state_is_unknown() {
    for state in [
        UnknownLiveState::UndecodableKeyFile,
        UnknownLiveState::UndecodableLocator,
        UnknownLiveState::NoLocator,
        UnknownLiveState::OversizedLocator,
    ] {
        let profile = Profile::new();
        profile.t1_profile_with_a_live_entry(1);
        profile.record(&[2]);
        let (key_file, locator) = (
            key_file_path(&profile.database),
            t1_locator_path(&profile.database),
        );
        match state {
            UnknownLiveState::UndecodableKeyFile => std::fs::write(key_file, [1, 2, 3]).unwrap(),
            UnknownLiveState::UndecodableLocator => std::fs::write(locator, [9, 9, 9]).unwrap(),
            UnknownLiveState::NoLocator => std::fs::remove_file(locator).unwrap(),
            UnknownLiveState::OversizedLocator => {
                let mut oversized = vec![1, 0x10];
                oversized.resize(LOCATOR_MAX_LEN + 1, 7);
                std::fs::write(locator, oversized).unwrap();
            }
        }
        let before = profile.read(".t1-attempts");
        let source = ScriptedSource::answering(&[DELETED, DELETED]);
        let mut lock = profile.lock();

        let cleaned = profile
            .files(&PlatformFiles)
            .clean_up_attempts(&mut lock, &source);

        assert!(cleaned.is_err(), "{state:?}");
        assert_eq!(source.asked(), NONE, "{state:?}");
        assert_eq!(profile.read(".t1-attempts"), before, "{state:?}");
    }
}

/// S7, mutants m8, m9, m20: an entry is retired only on `Deleted` or
/// `AbsentFinal`, never on `AbsentPending` or an error of any class.
#[test]
fn a_clean_up_retires_only_on_deleted_or_absent_final() {
    let mut rows = vec![
        (DELETED, true),
        (Ok(Removal::AbsentFinal), true),
        (PENDING, false),
        (
            Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
            false,
        ),
        (
            Err(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
            false,
        ),
    ];
    for reason in [
        TemporaryReason::StoreLocked,
        TemporaryReason::Busy,
        TemporaryReason::PermissionDenied,
        TemporaryReason::ServiceUnavailable,
        TemporaryReason::WrongAdapter,
        TemporaryReason::AdapterFault,
        TemporaryReason::Unclassified,
    ] {
        rows.push((Err(FactorSourceError::Temporary(reason)), false));
    }
    for (answer, retires) in rows {
        let profile = Profile::new();
        profile.record(&[1]);
        let source = ScriptedSource::answering(&[answer]);
        let mut lock = profile.lock();

        let report = profile
            .files(&PlatformFiles)
            .clean_up_attempts(&mut lock, &source)
            .unwrap();

        assert_eq!(listed(&profile.database).is_empty(), retires, "{answer:?}");
        assert_eq!(report.retired, usize::from(retires), "{answer:?}");
        assert_eq!(report.stopped, answer.is_err(), "{answer:?}");
    }
}

/// S8, mutant m10: the run stops at its first error; what it retired before
/// is still written.
#[test]
fn a_clean_up_stops_at_the_first_temporary_failure() {
    let profile = Profile::new();
    profile.record(&[1, 2, 3]);
    let source = ScriptedSource::answering(&[STALLED]);
    let mut lock = profile.lock();
    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &source)
        .unwrap();
    assert_eq!(source.asked().len(), 1, "one call, one bound");
    assert_eq!((report.kept, report.stopped), (3, true));
    drop(lock);

    let source = ScriptedSource::answering(&[DELETED, STALLED]);
    let mut lock = profile.lock();
    profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &source)
        .unwrap();

    assert_eq!(source.asked(), [name(1).bytes(), name(2).bytes()]);
    assert_eq!(
        listed(&profile.database),
        [name(2).bytes(), name(3).bytes()]
    );
}

/// S9, mutant m19.
#[test]
fn a_clean_up_with_a_source_of_another_kind_asks_nothing() {
    let profile = Profile::new();
    profile.record(&[1]);
    let before = profile.read(".t1-attempts");
    for kind in [FactorKind::LinuxTpm, FactorKind::MacosSe, FactorKind::None] {
        let source = ScriptedSource::of_kind(kind);
        let mut lock = profile.lock();

        let cleaned = profile
            .files(&PlatformFiles)
            .clean_up_attempts(&mut lock, &source);

        assert_eq!(
            cleaned,
            Err(StoreError::KeyFile(KeyFileError::KindMismatch)),
            "{kind:?}"
        );
        assert_eq!(source.asked(), NONE);
        assert_eq!(profile.read(".t1-attempts"), before);
    }
}

/// S10.
#[test]
fn a_failed_retire_write_keeps_every_entry() {
    let profile = Profile::new();
    profile.record(&[1, 2]);
    let before = profile.read(".t1-attempts");
    let source = ScriptedSource::answering(&[DELETED, DELETED]);
    let steps = Steps::failing(Step::Retire);
    let mut lock = profile.lock();

    let cleaned = profile.files(&steps).clean_up_attempts(&mut lock, &source);

    assert!(matches!(cleaned, Err(StoreError::Io(_))), "{cleaned:?}");
    assert_eq!(profile.read(".t1-attempts"), before);
}

// ---- removal and clearing ----

/// S11 (criterion 3), mutants m14 and m16.
#[test]
fn a_profile_with_a_pending_attempt_is_not_removed() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    files.create(&mut lock, &key_file(0x20), None).unwrap();
    std::fs::write(&profile.database, b"database").unwrap();
    drop(lock);
    profile.record(&[1]);
    let before = [
        std::fs::read(&profile.database).ok(),
        profile.read(".rootkey"),
        profile.read(".t1-attempts"),
    ];
    let mut lock = profile.lock();
    let source = ScriptedSource::answering(&[]);

    assert_eq!(
        files.remove_profile(&mut lock, &source),
        Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))
    );
    assert_eq!(source.asked(), NONE);

    let after = [
        std::fs::read(&profile.database).ok(),
        profile.read(".rootkey"),
        profile.read(".t1-attempts"),
    ];
    assert_eq!(after, before);
}

/// S12 (criterion 3, ruling 8/6), mutants m15 and m15b: clearing keeps the list
/// byte for byte, a live entry included (its name is listed already, so the
/// listing of card PS-963 writes nothing, holder SL-HOLD-PS963-r2 8/7 item 3),
/// removes the other leftovers, and the clean-up of the next creation at that
/// path removes the inherited item. A name not listed yet is appended with origin
/// `0x02`: case CL9 of `tests/it/key_file_removal.rs`.
#[test]
fn a_clearing_keeps_the_attempt_list_and_the_next_creation_cleans_it() {
    let profile = Profile::new();
    profile.t1_profile_with_a_live_entry(1);
    let before = profile.read(".t1-attempts");
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);

    files.clear_incomplete_creation(&mut lock).unwrap();

    assert!(profile.read(".rootkey").is_none());
    assert!(profile.read(".locator-10").is_none());
    assert_eq!(profile.read(".t1-attempts"), before, "the list is kept");
    assert_eq!(listed(&profile.database), [name(1).bytes()]);

    let source = ScriptedSource::answering(&[DELETED]);
    let report = files.clean_up_attempts(&mut lock, &source).unwrap();

    assert_eq!(source.asked(), [name(1).bytes()], "no longer live: removed");
    assert_eq!((report.retired, report.dropped_live), (1, 0));
    assert!(!list_path(&profile.database).exists());
}

/// S13.
#[test]
fn a_profile_whose_only_entry_is_live_is_removed_and_leaves_no_list() {
    let profile = Profile::new();
    profile.t1_profile_with_a_live_entry(1);
    std::fs::write(&profile.database, b"database").unwrap();
    let mut lock = profile.lock();
    let source = ScriptedSource::answering(&[DELETED]);

    assert_eq!(
        profile
            .files(&PlatformFiles)
            .remove_profile(&mut lock, &source),
        Ok(ProfileRemoved::Complete)
    );

    assert_eq!(source.asked(), [name(1).bytes()], "its item goes too");
    assert!(!list_path(&profile.database).exists());
    assert!(profile.read(".rootkey").is_none());
    assert!(!profile.database.exists());
}

/// S14, mutant m15: a malformed list refuses the removal, and the clearing
/// keeps it as it is.
#[test]
fn a_malformed_attempt_list_refuses_removal_and_is_kept_by_clearing() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    files.create(&mut lock, &key_file(0x20), None).unwrap();
    std::fs::write(&profile.database, b"database").unwrap();
    let malformed = vec![1, 0];
    std::fs::write(list_path(&profile.database), &malformed).unwrap();

    assert_eq!(
        files.remove_profile(&mut lock, &ScriptedSource::answering(&[])),
        Err(StoreError::KeyFile(KeyFileError::AttemptListMalformed))
    );
    assert!(profile.database.exists());
    assert!(profile.read(".rootkey").is_some());

    std::fs::remove_file(&profile.database).unwrap();
    files.clear_incomplete_creation(&mut lock).unwrap();

    assert!(profile.read(".rootkey").is_none());
    assert_eq!(profile.read(".t1-attempts"), Some(malformed));
}

// ---- crash points (holder 4/6) ----

/// S15: k0, c3, c3b and c4 of holder note 4/6, each followed by a clean-up. The
/// other points are answers of the store, not file states: c1, c2 and c5 are the
/// `AbsentPending`, `AbsentFinal` and `Deleted` rows of S7 and S17; c6 and c7 (the
/// retire write lost) are S10; k1 is the barrier of the shared atomic write
/// (PS-877 (d)), before which no attempt is minted (P3).
#[test]
fn every_crash_point_of_a_t1_creation_is_recovered_by_a_clean_up() {
    // k0: the list write fails: no entry, no attempt.
    let profile = Profile::new();
    let mut lock = profile.lock();
    let steps = Steps::failing(Step::Record);
    assert!(
        profile
            .files(&steps)
            .record_attempt(&mut lock, prepared(1))
            .is_err()
    );
    assert!(!list_path(&profile.database).exists());
    drop(lock);

    // c3: the item exists, nothing else was written: not live, removed.
    // c3b: locator-10 written, the key file not: not live, removed.
    for failing in [Step::LocatorWrite, Step::KeyFileCreate] {
        let profile = Profile::new();
        let mut lock = profile.lock();
        let steps = Steps::failing(failing);
        let files = profile.files(&steps);
        let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
        assert!(files.create_t1(attempt, &key_file(0x10)).is_err());
        let source = ScriptedSource::answering(&[DELETED]);

        let report = profile
            .files(&PlatformFiles)
            .clean_up_attempts(&mut lock, &source)
            .unwrap();

        assert_eq!(source.asked(), [name(1).bytes()], "{failing:?}");
        assert_eq!(report.retired, 1, "{failing:?}");
        assert!(!list_path(&profile.database).exists(), "{failing:?}");
    }

    // c4: the key file is durable and the entry still listed: live, dropped
    // without a call.
    let profile = Profile::new();
    profile.t1_profile_with_a_live_entry(1);
    let source = ScriptedSource::answering(&[]);
    let mut lock = profile.lock();
    let report = profile
        .files(&PlatformFiles)
        .clean_up_attempts(&mut lock, &source)
        .unwrap();
    assert_eq!(source.asked(), NONE);
    assert_eq!(report.dropped_live, 1);
    assert!(!list_path(&profile.database).exists());
}

/// S16.
#[test]
fn every_attempt_method_refuses_the_lock_of_another_database_before_any_io() {
    let one = Profile::new();
    let two = Profile::new();
    let mut lock_of_one = one.lock();
    let steps = Steps::recording();
    let files_of_two = two.files(&steps);
    let source = ScriptedSource::answering(&[]);

    assert_eq!(
        files_of_two
            .record_attempt(&mut lock_of_one, prepared(1))
            .err(),
        Some(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(
        files_of_two.clean_up_attempts(&mut lock_of_one, &source),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(
        files_of_two.remove_profile(&mut lock_of_one, &source),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(steps.calls(), 0, "no read, write or remove");

    // The staging database under an attempt: `tests/it/key_files.rs`, which holds
    // the one real key derivation of the store tests.
    let attempt = one
        .files(&PlatformFiles)
        .record_attempt(&mut lock_of_one, prepared(1))
        .unwrap();
    assert_eq!(
        files_of_two.create_t1(attempt, &key_file(0x10)),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(steps.calls(), 0, "no read, write or remove");
    assert!(!two.directory.path().join("profile.db.rootkey").exists());
}

/// S17 (the INFO of SL-PS966, accepted): a set-up that failed after its item was
/// created keeps its entry; a clean-up in the same boot keeps it, one from
/// another boot retires it.
#[test]
fn a_failed_set_up_keeps_its_entry_until_a_removal_from_another_boot() {
    let profile = Profile::new();
    profile.record(&[1]);
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);

    let same_boot = ScriptedSource::answering(&[PENDING]);
    files.clean_up_attempts(&mut lock, &same_boot).unwrap();
    assert_eq!(listed(&profile.database), [name(1).bytes()]);

    let another_boot = ScriptedSource::answering(&[Ok(Removal::AbsentFinal)]);
    files.clean_up_attempts(&mut lock, &another_boot).unwrap();
    assert_eq!(listed(&profile.database), NONE);
}

/// S18 (note 7/6 item 2), mutant m21: a clean-up run through the reborrow while
/// the attempt lives retires its entry; the creation then writes nothing.
#[test]
fn a_t1_creation_whose_entry_was_retired_writes_nothing() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    let mut attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    let source = ScriptedSource::answering(&[DELETED]);
    files
        .clean_up_attempts(attempt.lock_mut(), &source)
        .unwrap();

    assert_eq!(
        files.create_t1(attempt, &key_file(0x10)),
        Err(StoreError::KeyFile(KeyFileError::AttemptNotListed))
    );

    assert!(profile.read(".rootkey").is_none());
    assert!(profile.read(".locator-10").is_none());
}

/// Review SL-PS967 item 4, mutant sl4: an attempt pairs only with a key file of
/// kind 0x10. Any other kind is refused before a write, and the entry stays
/// listed, so no item is left without a record.
#[test]
fn a_t1_creation_with_a_key_file_of_another_kind_writes_nothing_and_keeps_the_entry() {
    let profile = Profile::new();
    let mut lock = profile.lock();
    let files = profile.files(&PlatformFiles);
    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();

    assert_eq!(
        files.create_t1(attempt, &key_file(0x20)),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );

    assert_eq!(listed(&profile.database), [name(1).bytes()]);
    assert!(profile.read(".rootkey").is_none());
    assert!(profile.read(".locator-10").is_none());
}

// ---- the kind change of card PS-843 (holder SL-HOLD-PS843-r2 4/6, K1 to K16) ----

/// The `(origin, name)` entries the list of `database` holds, in order; empty when
/// there is none.
fn entries(database: &Path) -> Vec<(AttemptOrigin, Vec<u8>)> {
    let Ok(bytes) = std::fs::read(list_path(database)) else {
        return Vec::new();
    };
    pigeon_platform::key_files::AttemptList::decode(&bytes)
        .unwrap()
        .entries()
        .iter()
        .map(|entry| (entry.origin(), entry.name().bytes().to_vec()))
        .collect()
}

const SUPERSEDED: AttemptOrigin = AttemptOrigin::SupersededLiveName;

/// The payload of `database`'s locator of kind `0x10`, if it decodes.
fn t1_locator_payload(database: &Path) -> Option<Vec<u8>> {
    let bytes = std::fs::read(t1_locator_path(database)).ok()?;
    match bytes.as_slice() {
        [1, 0x10, payload @ ..] => Some(payload.to_vec()),
        _ => None,
    }
}

/// A canonical locator file of kind `0x10` naming `name`.
fn t1_locator_bytes(name: &KeyLocator) -> Vec<u8> {
    [vec![1, 0x10], name.bytes().to_vec()].concat()
}

impl Profile {
    /// A T1 profile whose live locator holds `name(byte)`, through the attempt
    /// chain, with an empty list.
    fn t1_profile(&self, byte: u8) {
        let mut lock = self.lock();
        let files = self.files(&PlatformFiles);
        let attempt = files.record_attempt(&mut lock, prepared(byte)).unwrap();
        files.create_t1(attempt, &key_file(0x10)).unwrap();
        assert_eq!(listed(&self.database), NONE);
    }

    /// A profile of `kind` (T0 or T2) with no list.
    fn profile_of_kind(&self, kind: u8) {
        let mut lock = self.lock();
        let locator = (kind != 0x20).then(|| Locator::new(kind, vec![kind; 8]).unwrap());
        self.files(&PlatformFiles)
            .create(&mut lock, &key_file(kind), locator.as_ref())
            .unwrap();
    }

    /// The kind change away from T1 onto T2 through `files`, with `source`.
    fn change_to_t2(
        &self,
        files: &dyn FileSystem,
        source: &dyn FactorSource,
    ) -> Result<KindChanged, StoreError> {
        let mut lock = self.lock();
        self.files(files)
            .change_kind(&mut lock, &wrap_of_kind(0x20), None, source)
    }

    /// The kind of the key file as an unlock reads it.
    fn kind(&self) -> u8 {
        self.files(&PlatformFiles)
            .read_for_unlock()
            .unwrap()
            .0
            .factor_kind()
    }
}

/// K1, mutant n13: the old name is recorded only once the new key file is
/// durable: at the record the key file is of the new kind with its locator, and
/// locator-10 is still there.
#[test]
fn a_kind_change_away_from_t1_lists_the_old_name_once_the_new_key_file_is_durable() {
    let profile = Profile::new();
    profile.t1_profile(1);
    let steps = Steps::watching(&profile.database);
    let source = ScriptedSource::answering(&[DELETED]);
    let mut lock = profile.lock();

    let changed = profile.files(&steps).change_kind(
        &mut lock,
        &wrap_of_kind(0x01),
        Some(&Locator::new(0x01, vec![1; 8]).unwrap()),
        &source,
    );

    assert_eq!(changed, Ok(KindChanged::Complete));
    assert_eq!(
        *steps.seen_at_record.borrow(),
        [(Some((0x01, Some(0x01))), true)]
    );
    assert_eq!(
        steps.order(),
        [
            Step::OtherLocatorWrite,
            Step::KeyFileWrite,
            Step::Superseded,
            Step::T1LocatorRemove,
            Step::Retire
        ]
    );
}

/// K2, mutant n14: the old item goes through the clean-up, asked once with the
/// exact name; then nothing of T1 is left.
#[test]
fn a_kind_change_away_from_t1_removes_the_old_item_through_the_clean_up() {
    let profile = Profile::new();
    profile.t1_profile(1);
    let source = ScriptedSource::answering(&[DELETED]);

    assert_eq!(
        profile.change_to_t2(&PlatformFiles, &source),
        Ok(KindChanged::Complete)
    );

    assert_eq!(source.asked(), [name(1).bytes()]);
    assert!(!list_path(&profile.database).exists());
    assert!(profile.read(".locator-10").is_none());
    assert_eq!(profile.kind(), 0x20);
}

/// K3, mutant n18: a removal that does not retire the record (each temporary
/// class, each key-loss class, `AbsentPending`) keeps the old name listed with
/// `0x02`, and the change still answers `Ok`.
#[test]
fn a_kind_change_away_from_t1_whose_removal_does_not_retire_keeps_the_name() {
    let mut answers = vec![
        PENDING,
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
    ];
    for reason in [
        TemporaryReason::StoreLocked,
        TemporaryReason::Busy,
        TemporaryReason::PermissionDenied,
        TemporaryReason::ServiceUnavailable,
        TemporaryReason::WrongAdapter,
        TemporaryReason::AdapterFault,
        TemporaryReason::Unclassified,
    ] {
        answers.push(Err(FactorSourceError::Temporary(reason)));
    }
    for answer in answers {
        let profile = Profile::new();
        profile.t1_profile(1);
        let source = ScriptedSource::answering(&[answer]);

        assert_eq!(
            profile.change_to_t2(&PlatformFiles, &source),
            Ok(KindChanged::OldFactorKept),
            "{answer:?}"
        );

        assert_eq!(
            entries(&profile.database),
            [(SUPERSEDED, name(1).bytes().to_vec())],
            "{answer:?}"
        );
        assert_eq!(profile.kind(), 0x20, "the new kind opens");
        assert!(profile.read(".locator-10").is_none());
    }
}

/// K4, mutants n11, n15, n29 and n31: away from T1, a source of another kind, a
/// full list without the old name, a malformed list and a live locator-10 with an
/// empty payload (no name to list) are refused before step 1: no write, the key
/// file, locator-10 and the list byte-equal, the source asked nothing.
#[test]
fn a_kind_change_away_from_t1_refused_before_step_one_writes_nothing() {
    let malformed = vec![1, 2, 1, 0, 1, b'a', 1, 0, 1, b'a'];
    for case in 0..4 {
        let profile = Profile::new();
        profile.t1_profile(1);
        let (source, expected) = match case {
            0 => (
                ScriptedSource::of_kind(FactorKind::MacosSe),
                StoreError::KeyFile(KeyFileError::KindMismatch),
            ),
            1 => {
                profile.record(&[2, 3, 4, 5, 6, 7, 8, 9]);
                (
                    ScriptedSource::answering(&[]),
                    StoreError::KeyFile(KeyFileError::AttemptListFull),
                )
            }
            2 => {
                std::fs::write(list_path(&profile.database), &malformed).unwrap();
                (
                    ScriptedSource::answering(&[]),
                    StoreError::KeyFile(KeyFileError::AttemptListMalformed),
                )
            }
            _ => {
                std::fs::write(t1_locator_path(&profile.database), [1, 0x10]).unwrap();
                (
                    ScriptedSource::answering(&[]),
                    StoreError::KeyFile(KeyFileError::LocatorUnusable),
                )
            }
        };
        let before = (
            profile.read(".rootkey"),
            profile.read(".locator-10"),
            profile.read(".t1-attempts"),
        );
        let steps = Steps::recording();

        assert_eq!(
            profile.change_to_t2(&steps, &source),
            Err(expected),
            "case {case}"
        );

        assert_eq!(steps.order(), NO_STEP, "case {case}: nothing written");
        assert_eq!(source.asked(), NONE, "case {case}");
        assert_eq!(
            (
                profile.read(".rootkey"),
                profile.read(".locator-10"),
                profile.read(".t1-attempts"),
            ),
            before,
            "case {case}"
        );
    }
}

/// K5, mutant n17: a failure of any step after the new key file (the listing, the
/// removal of locator-10, the write of the clean-up; the removal of an old T0
/// locator) is `OldFactorKept`, never an error, and the new kind opens.
#[test]
fn a_kind_change_away_from_t1_never_fails_after_its_key_file() {
    for failing in [Step::Superseded, Step::T1LocatorRemove, Step::Retire] {
        let profile = Profile::new();
        profile.t1_profile(1);
        let source = ScriptedSource::answering(&[DELETED]);

        assert_eq!(
            profile.change_to_t2(&Steps::failing(failing), &source),
            Ok(KindChanged::OldFactorKept),
            "{failing:?}"
        );

        assert_eq!(profile.kind(), 0x20, "{failing:?}");
    }
    let profile = Profile::new();
    profile.profile_of_kind(0x01);
    let source = ScriptedSource::answering(&[]);
    assert_eq!(
        profile.change_to_t2(&Steps::failing(Step::OtherLocatorRemove), &source),
        Ok(KindChanged::OldFactorKept)
    );
    assert_eq!(profile.kind(), 0x20);
    assert!(
        profile.read(".locator-01").is_some(),
        "the old locator is kept"
    );
}

/// K6, mutant n12: stopped after any step, the old T1 name is on the disk: in the
/// list or in locator-10.
#[test]
fn the_old_t1_name_is_on_the_disk_at_every_crash_point() {
    for failing in [
        Step::OtherLocatorWrite,
        Step::KeyFileWrite,
        Step::Superseded,
        Step::T1LocatorRemove,
        Step::Retire,
    ] {
        let profile = Profile::new();
        profile.t1_profile(1);
        let source = ScriptedSource::answering(&[DELETED]);
        let mut lock = profile.lock();

        let _ = profile.files(&Steps::failing(failing)).change_kind(
            &mut lock,
            &wrap_of_kind(0x01),
            Some(&Locator::new(0x01, vec![1; 8]).unwrap()),
            &source,
        );

        let listed = entries(&profile.database)
            .iter()
            .any(|(_, listed)| listed == name(1).bytes());
        let held = t1_locator_payload(&profile.database).as_deref() == Some(name(1).bytes());
        assert!(listed || held, "{failing:?}: the old name is on the disk");
    }
}

/// K7, mutant n16: a kind change between other kinds asks the source nothing, not
/// even its kind, and leaves a stale locator-10 and the list as they were.
#[test]
fn a_kind_change_between_other_kinds_asks_the_source_nothing() {
    let changes: [(u8, u8); 2] = [(0x20, 0x01), (0x01, 0x20)];
    for (from, to) in changes {
        let profile = Profile::new();
        profile.profile_of_kind(from);
        profile.record(&[4]);
        std::fs::write(
            t1_locator_path(&profile.database),
            t1_locator_bytes(&name(9)),
        )
        .unwrap();
        let before = (profile.read(".locator-10"), profile.read(".t1-attempts"));
        let source = ScriptedSource::answering(&[]);
        let new_locator = (to != 0x20).then(|| Locator::new(to, vec![to; 8]).unwrap());
        let mut lock = profile.lock();

        assert_eq!(
            profile.files(&PlatformFiles).change_kind(
                &mut lock,
                &wrap_of_kind(to),
                new_locator.as_ref(),
                &source
            ),
            Ok(KindChanged::Complete)
        );

        assert_eq!(source.asked(), NONE);
        assert_eq!(source.kind_asked(), 0);
        assert_eq!(
            (profile.read(".locator-10"), profile.read(".t1-attempts")),
            before
        );
    }
}

// ---- the move onto T1 over a real re-wrap (card PS-973) ----

/// The password of the real key files below.
const TYPED: &str = "store test password";

fn password() -> Password {
    Password::for_set(TYPED).unwrap()
}

/// Unknown memory: no advisory check and never a raise.
struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

fn with_environment<R>(run: impl FnOnce(&UnlockEnvironment<'_>) -> R) -> R {
    let (memory, clock, gate) = (
        UnknownMemory,
        ManualMonotonicClock::stopped(),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: test_cost::policy(),
    };
    run(&environment)
}

/// A password-only key file from the real chain: `create_password_only`, then
/// `create_database_key`. Not written anywhere.
fn real_t2_key_file() -> KeyFile {
    let (root_key, wrapped) =
        with_environment(|environment| create_password_only(&password(), environment).unwrap());
    let (_, database_key) = create_database_key(&root_key).unwrap();
    KeyFile {
        root_key: wrapped,
        database_key,
    }
}

/// A T1 store kept in memory (card PS-973), as in `tests/it/database.rs`: it stands
/// in for the OS credential store, not for cryptography. `pigeon-crypto` makes the
/// T1 value and the wrap; this only stores the value under the recorded name and
/// hands it back.
struct MemoryKeychain {
    name: Vec<u8>,
    item: Mutex<Option<zeroize::Zeroizing<[u8; T1Value::LEN]>>>,
}

impl MemoryKeychain {
    /// The store of the item that attempt `byte` names.
    fn for_attempt(byte: u8) -> Self {
        Self {
            name: name(byte).bytes().to_vec(),
            item: Mutex::new(None),
        }
    }
}

impl OpenedForTests for MemoryKeychain {}

impl FactorSource for MemoryKeychain {
    fn kind(&self) -> FactorKind {
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Ok(PreparedLocator::for_tests(KeyLocator::new(
            self.name.clone(),
        )))
    }

    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        let NewKey::Stored { attempt, value } = key else {
            panic!("a T1 store is given a recorded attempt and the value");
        };
        assert_eq!(attempt.locator().bytes(), self.name, "the recorded name");
        *self.item.lock().unwrap() = Some(zeroize::Zeroizing::new(*value.bytes()));
        Ok(Created::Stored(attempt))
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        if locator.bytes() == self.name {
            self.item.lock().unwrap().take();
        }
        Ok(Removal::Deleted)
    }

    fn raw_output(
        &self,
        locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        assert!(matches!(input, HardwareInput::Stored), "T1 has no input");
        assert_eq!(locator.bytes(), self.name, "the locator names the item");
        let item = self.item.lock().unwrap();
        let value = item
            .as_ref()
            .ok_or(FactorSourceError::KeyLost(KeyLossReason::KeyMissing))?;
        out.buffer_mut().copy_from_slice(&value[..]);
        Ok(T1Value::LEN)
    }
}

/// The token of the real re-wrap of `checked` (its wrapped root key and database
/// key, opened with [`TYPED`]) under `attempt`, through `keychain`: the only way to
/// make one (no test mint, holder SL-HOLD-PS973 H7).
fn rewrap_token<'lock>(
    checked: &KeyFile,
    keychain: &MemoryKeychain,
    attempt: RecordedAttempt<'lock>,
) -> ExistingRootKeyT1Wrap<'lock> {
    with_environment(|environment| {
        rewrap_onto_os_keychain(
            &checked.root_key,
            &checked.database_key,
            &password(),
            keychain,
            attempt,
            &SystemClock,
            environment,
        )
        .unwrap()
    })
}

impl Profile {
    /// A T2 profile whose key file is `key_file`, with no list.
    fn t2_profile_with(&self, key_file: &KeyFile) {
        let mut lock = self.lock();
        self.files(&PlatformFiles)
            .create(&mut lock, key_file, None)
            .unwrap();
    }

    /// The key file as an unlock reads it.
    fn key_file(&self) -> KeyFile {
        self.files(&PlatformFiles).read_for_unlock().unwrap().0
    }
}

/// S1 (holder SL-HOLD-PS973 5/7): the re-wrap of this profile's key file moves it
/// onto T1: the key file holds the token's wrap and the same database key, the
/// locator names the item, and the T1 wrap opens with the password and the stored
/// value to a root key that still opens the database key.
#[test]
fn a_rewrap_of_this_key_file_moves_it_onto_t1_and_the_database_key_still_opens() {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    let keychain = MemoryKeychain::for_attempt(1);
    let files = profile.files(&PlatformFiles);
    let mut lock = profile.lock();
    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    let token = rewrap_token(&key_file, &keychain, attempt);
    let new_wrap = token.wrap().clone();

    assert_eq!(files.change_kind_to_t1(token), Ok(KindChanged::Complete));

    let stored = profile.key_file();
    assert_eq!(stored.factor_kind(), 0x10);
    assert_eq!(stored.root_key.to_bytes(), new_wrap.to_bytes());
    assert_eq!(
        stored.database_key.to_bytes(),
        key_file.database_key.to_bytes()
    );
    assert_eq!(
        t1_locator_payload(&profile.database).as_deref(),
        Some(name(1).bytes())
    );
    assert_eq!(listed(&profile.database), NONE);
    let root_key = with_environment(|environment| {
        unlock_with_factor(
            &stored.root_key,
            Some(&Password::for_unlock(TYPED).unwrap()),
            FactorAccess::new(&keychain, &name(1)),
            RamPolicy::Checked,
            environment,
        )
        .unwrap()
        .into_parts()
        .0
    });
    assert!(open_database_key(&root_key, &stored.database_key).is_ok());
}

/// S2, mutants m8 and m9 (holder SL-HOLD-PS973 H8): a re-wrap checked against
/// another key file is refused before the stray listing and before any write: a
/// token of profile A given with an attempt of profile B, and a key file of B whose
/// database key is not the one the token checked. The key file, locator-10 (a
/// stale one, which the listing would list) and the list stay byte-equal, and the
/// entry stays listed.
#[test]
fn a_rewrap_checked_against_another_key_file_is_refused_and_writes_nothing() {
    let key_file_of_a = real_t2_key_file();
    let key_file_of_b = real_t2_key_file();
    let mixed = KeyFile {
        root_key: key_file_of_b.root_key.clone(),
        database_key: key_file_of_a.database_key.clone(),
    };
    for (stored, checked) in [(&key_file_of_b, &key_file_of_a), (&mixed, &key_file_of_b)] {
        let profile = Profile::new();
        profile.t2_profile_with(stored);
        std::fs::write(
            t1_locator_path(&profile.database),
            t1_locator_bytes(&name(7)),
        )
        .unwrap();
        let steps = Steps::recording();
        let files = profile.files(&steps);
        let mut lock = profile.lock();
        let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
        let token = rewrap_token(checked, &MemoryKeychain::for_attempt(1), attempt);
        let before = (
            profile.read(".rootkey"),
            profile.read(".locator-10"),
            profile.read(".t1-attempts"),
        );

        assert_eq!(
            files.change_kind_to_t1(token),
            Err(StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile))
        );

        assert_eq!(steps.order(), [Step::Record], "no listing, no write");
        assert_eq!(
            (
                profile.read(".rootkey"),
                profile.read(".locator-10"),
                profile.read(".t1-attempts"),
            ),
            before
        );
        assert_eq!(listed(&profile.database), [name(1).bytes()]);
    }
}

/// S3, mutant m10: a key file rewritten after the re-wrap (here a password change
/// of the same root key: the database key is unchanged) is refused, with nothing
/// written: the password was proven against a wrap the file no longer holds.
#[test]
fn a_key_file_rewritten_after_the_rewrap_is_refused() {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    let changed = {
        with_environment(|environment| {
            change_password(
                &key_file.root_key,
                &Password::for_unlock(TYPED).unwrap(),
                &Password::for_set("a changed store test password").unwrap(),
                environment,
            )
            .unwrap()
        })
    };
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    files.replace_root_key(&mut lock, &changed).unwrap();
    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);
    let before = profile.read(".rootkey");

    assert_eq!(
        files.change_kind_to_t1(token),
        Err(StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile))
    );

    assert_eq!(steps.order(), [Step::KeyFileWrite, Step::Record]);
    assert_eq!(profile.read(".rootkey"), before);
    assert!(profile.read(".locator-10").is_none());
    assert_eq!(listed(&profile.database), [name(1).bytes()]);
}

/// C13 (store half): the new error says what failed in constant text, with no
/// byte of a wrap or a path.
#[test]
fn the_wrap_of_another_key_file_error_shows_constant_text_and_no_bytes() {
    let error = StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile);
    assert_eq!(
        error.to_string(),
        "the T1 re-wrap was checked against another key file"
    );
    assert_eq!(format!("{error:?}"), "KeyFile(WrapOfAnotherKeyFile)");
}

/// K8 (S4), mutants n19 and n23: a move onto T1 over a stale locator-10 lists that
/// stale name first, then writes locator-10 and the key file, then drops its own
/// entry.
#[test]
fn a_kind_change_onto_t1_lists_the_stale_stray_before_it_writes() {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    std::fs::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(7)),
    )
    .unwrap();
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);

    assert_eq!(files.change_kind_to_t1(token), Ok(KindChanged::Complete));

    assert_eq!(
        steps.order(),
        [
            Step::Record,
            Step::Superseded,
            Step::LocatorWrite,
            Step::KeyFileWrite,
            Step::Retire
        ]
    );
    assert_eq!(
        entries(&profile.database),
        [(SUPERSEDED, name(7).bytes().to_vec())]
    );
    assert_eq!(
        t1_locator_payload(&profile.database).as_deref(),
        Some(name(1).bytes())
    );
    assert_eq!(profile.kind(), 0x10);
}

/// K9 (S4), mutant n20: a stale locator-10 that cannot be listed (a full list, a
/// malformed list, a record that fails) stops the move with nothing written: the
/// key file and the stale file byte-equal, the attempt still listed. Unusable
/// stale bytes no longer reach the move: the record refuses them first (case A7,
/// holder SL-HOLD-PS963-r2 8/7 item 2).
#[test]
fn a_kind_change_onto_t1_whose_stale_stray_cannot_be_listed_writes_nothing() {
    let key_file = real_t2_key_file();
    for case in 1..4 {
        let profile = Profile::new();
        profile.t2_profile_with(&key_file);
        let stale = t1_locator_bytes(&name(7));
        std::fs::write(t1_locator_path(&profile.database), &stale).unwrap();
        if case == 1 {
            // Seven other names, never the stale name 7: a listed `0x01` name is
            // rewritten to `0x02` in place, also in a full list (ADR 0008 2.10).
            profile.record(&[2, 3, 4, 5, 6, 8, 9]);
        }
        let steps = if case == 3 {
            Steps::failing(Step::Superseded)
        } else {
            Steps::recording()
        };
        let files = profile.files(&steps);
        let mut lock = profile.lock();
        let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
        let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);
        if case == 2 {
            std::fs::write(list_path(&profile.database), [1, 1, 9]).unwrap();
        }
        let before = (profile.read(".rootkey"), profile.read(".t1-attempts"));
        let expected = match case {
            1 => StoreError::KeyFile(KeyFileError::AttemptListFull),
            2 => StoreError::KeyFile(KeyFileError::AttemptListMalformed),
            _ => StoreError::Io(io::ErrorKind::Other),
        };

        assert_eq!(files.change_kind_to_t1(token), Err(expected), "case {case}");

        assert!(steps.writes().is_empty(), "case {case}: nothing written");
        assert_eq!(
            (profile.read(".rootkey"), profile.read(".t1-attempts")),
            before,
            "case {case}"
        );
        assert_eq!(profile.read(".locator-10"), Some(stale), "case {case}");
        if case != 2 {
            assert!(listed(&profile.database).contains(&name(1).bytes().to_vec()));
        }
    }
}

/// K10 (S4), mutant n21: an attempt whose entry was retired meanwhile writes
/// nothing.
#[test]
fn a_kind_change_onto_t1_whose_attempt_was_retired_writes_nothing() {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);
    std::fs::remove_file(list_path(&profile.database)).unwrap();
    let before = profile.read(".rootkey");

    assert_eq!(
        files.change_kind_to_t1(token),
        Err(StoreError::KeyFile(KeyFileError::AttemptNotListed))
    );

    assert!(steps.writes().is_empty(), "nothing written");
    assert_eq!(profile.read(".rootkey"), before);
    assert!(profile.read(".locator-10").is_none());
}

/// K11 (S4), mutant n22: the entry of the attempt is dropped only after the key
/// file; a failed key-file write keeps it.
#[test]
fn a_kind_change_onto_t1_drops_its_entry_only_after_the_key_file() {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    let steps = Steps::failing(Step::KeyFileWrite);
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);

    assert!(files.change_kind_to_t1(token).is_err());

    assert!(!steps.order().contains(&Step::Retire));
    assert_eq!(listed(&profile.database), [name(1).bytes()]);
    assert_eq!(profile.kind(), 0x20, "the old kind still opens");
}

/// K12 (S4), mutant n27: a move onto T1 from T1 is refused (the same kind is a
/// re-wrap), with nothing written, before the binding is compared.
#[test]
fn a_kind_change_onto_t1_from_t1_is_refused() {
    let profile = Profile::new();
    profile.t1_profile(1);
    let key_file = real_t2_key_file();
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files.record_attempt(&mut lock, prepared(2)).unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(2), attempt);
    let before = (profile.read(".rootkey"), profile.read(".locator-10"));

    assert_eq!(
        files.change_kind_to_t1(token),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );

    assert!(steps.writes().is_empty(), "nothing written");
    assert_eq!(
        (profile.read(".rootkey"), profile.read(".locator-10")),
        before
    );
    assert_eq!(listed(&profile.database), [name(2).bytes()]);
}

// K13 of PS-843 (a wrap of another kind than `0x10`) has no case over a real token:
// the token's wrap is of kind `0x10` by construction (holder SL-HOLD-PS973 H7), so
// the type rules it out; `check_pair` stays in `change_kind_to_t1` as defence.

/// K14 (S4): an attempt that holds the lock of another database is refused before
/// any file operation of this one, before the binding is compared.
#[test]
fn a_kind_change_onto_t1_refuses_the_lock_of_another_database_before_any_io() {
    let one = Profile::new();
    let two = Profile::new();
    let key_file = real_t2_key_file();
    two.t2_profile_with(&key_file);
    let mut lock_of_one = one.lock();
    let attempt = one
        .files(&PlatformFiles)
        .record_attempt(&mut lock_of_one, prepared(1))
        .unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);
    let steps = Steps::recording();
    let before = two.read(".rootkey");

    assert_eq!(
        two.files(&steps).change_kind_to_t1(token),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );

    assert_eq!(steps.calls(), 0, "no read, write or remove");
    assert_eq!(two.read(".rootkey"), before);
    assert!(two.read(".locator-10").is_none());
}

/// K15 of PS-843 rewritten (S4): the move onto T1 from a T0 key file (whose old
/// locator PS-843 removed after the commit) no longer gets that far: the token's
/// current wrap is password only (holder SL-HOLD-PS973 H2 s1), so a T0 key file is
/// never the one it was checked against, and the binding refuses it with nothing
/// written; the T0 locator stays.
#[test]
fn a_kind_change_onto_t1_from_a_t0_key_file_is_refused_by_the_binding() {
    let profile = Profile::new();
    profile.profile_of_kind(0x01);
    let key_file = real_t2_key_file();
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);
    let before = (profile.read(".rootkey"), profile.read(".locator-01"));

    assert_eq!(
        files.change_kind_to_t1(token),
        Err(StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile))
    );

    assert!(steps.writes().is_empty(), "nothing written");
    assert_eq!(
        (profile.read(".rootkey"), profile.read(".locator-01")),
        before
    );
    assert_eq!(profile.kind(), 0x01);
    assert_eq!(listed(&profile.database), [name(1).bytes()]);
}

/// K16, mutant n26: the listing re-reads the key file, and a key file that is
/// missing, does not decode or is of kind `0x10` at that read lists nothing: the
/// old locator-10 is kept, and the change, already committed, is `OldFactorKept`.
#[test]
fn the_superseded_listing_refuses_a_key_file_that_is_not_another_kind() {
    let t1_key_file = {
        let profile = Profile::new();
        profile.t1_profile(1);
        profile.read(".rootkey").unwrap()
    };
    for answer in [
        SecondKeyFileRead::NotFound,
        SecondKeyFileRead::Bytes(b"not a key file".to_vec()),
        SecondKeyFileRead::Bytes(t1_key_file),
    ] {
        let profile = Profile::new();
        profile.t1_profile(1);
        let source = ScriptedSource::answering(&[]);
        let steps = Steps::answering_the_second_key_file_read(answer.clone());

        assert_eq!(
            profile.change_to_t2(&steps, &source),
            Ok(KindChanged::OldFactorKept),
            "{answer:?}"
        );

        assert!(
            entries(&profile.database).is_empty(),
            "{answer:?}: nothing listed"
        );
        assert_eq!(
            t1_locator_payload(&profile.database).as_deref(),
            Some(name(1).bytes()),
            "{answer:?}"
        );
        assert_eq!(source.asked(), NONE);
    }
}

// ---- the stale step of card PS-963 (holder SL-HOLD-PS963-r2 2/7 W3 and W4) ----

/// The unusable locator files of kind `0x10` of PS-843 D8.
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

const ATTEMPT: AttemptOrigin = AttemptOrigin::Attempt;

/// No step: what a call that wrote and removed nothing recorded.
const NO_STEP: [Step; 0] = [];

/// A1, mutants q20 and q21: a record over a stale locator of kind `0x10` with no
/// key file lists its name with origin `0x02` first, and leaves its file.
#[test]
fn a_record_over_a_stale_t1_locator_without_a_key_file_lists_it_first() {
    let profile = Profile::new();
    std::fs::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(0)),
    )
    .unwrap();
    let steps = Steps::recording();
    let mut lock = profile.lock();

    drop(
        profile
            .files(&steps)
            .record_attempt(&mut lock, prepared(1))
            .unwrap(),
    );

    assert_eq!(steps.order(), [Step::Superseded, Step::Record]);
    assert_eq!(
        entries(&profile.database),
        [
            (SUPERSEDED, name(0).bytes().to_vec()),
            (ATTEMPT, name(1).bytes().to_vec())
        ]
    );
    assert_eq!(
        t1_locator_payload(&profile.database).as_deref(),
        Some(name(0).bytes())
    );
}

/// A2 (escape E9), mutant q22: a record over an unusable stale locator of kind
/// `0x10` writes nothing and mints no attempt.
#[test]
fn a_record_over_an_unusable_stale_t1_locator_writes_nothing() {
    for unusable in unusable_t1_locators() {
        let profile = Profile::new();
        std::fs::write(t1_locator_path(&profile.database), &unusable).unwrap();
        let steps = Steps::recording();
        let mut lock = profile.lock();
        let shown = &unusable[..unusable.len().min(3)];

        assert_eq!(
            profile
                .files(&steps)
                .record_attempt(&mut lock, prepared(1))
                .err(),
            Some(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
            "{shown:?}"
        );

        assert_eq!(steps.order(), NO_STEP, "{shown:?}");
        assert!(!list_path(&profile.database).exists(), "{shown:?}");
        assert_eq!(
            profile.read(".locator-10"),
            Some(unusable.clone()),
            "{shown:?}"
        );
    }
}

/// A3, mutant q23: a record whose stale name cannot be listed (a full list, a
/// malformed list, a failed write) writes nothing and mints no attempt.
#[test]
fn a_record_whose_stale_name_cannot_be_listed_writes_nothing() {
    for case in 0..3 {
        let profile = Profile::new();
        let expected = match case {
            0 => {
                profile.record(&[2, 3, 4, 5, 6, 7, 8, 9]);
                StoreError::KeyFile(KeyFileError::AttemptListFull)
            }
            1 => {
                std::fs::write(list_path(&profile.database), [1, 0]).unwrap();
                StoreError::KeyFile(KeyFileError::AttemptListMalformed)
            }
            _ => StoreError::Io(io::ErrorKind::Other),
        };
        std::fs::write(
            t1_locator_path(&profile.database),
            t1_locator_bytes(&name(0)),
        )
        .unwrap();
        let steps = if case == 2 {
            Steps::failing(Step::Superseded)
        } else {
            Steps::recording()
        };
        let before = profile.read(".t1-attempts");
        let mut lock = profile.lock();

        assert_eq!(
            profile
                .files(&steps)
                .record_attempt(&mut lock, prepared(1))
                .err(),
            Some(expected),
            "case {case}"
        );

        assert!(!steps.order().contains(&Step::Record), "case {case}");
        assert_eq!(profile.read(".t1-attempts"), before, "case {case}");
        assert_eq!(
            profile.read(".locator-10"),
            Some(t1_locator_bytes(&name(0))),
            "case {case}"
        );
    }
}

/// A4: with seven entries and a stale name, the name is listed as the eighth and
/// the attempt is then refused: no name is lost.
#[test]
fn a_record_with_seven_entries_and_a_stale_name_lists_it_and_refuses_the_attempt() {
    let profile = Profile::new();
    profile.record(&[2, 3, 4, 5, 6, 7, 8]);
    std::fs::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(0)),
    )
    .unwrap();
    let mut lock = profile.lock();

    assert_eq!(
        profile
            .files(&PlatformFiles)
            .record_attempt(&mut lock, prepared(1))
            .err(),
        Some(StoreError::KeyFile(KeyFileError::AttemptListFull))
    );

    let listed = entries(&profile.database);
    assert_eq!(listed.len(), 8);
    assert_eq!(listed[7], (SUPERSEDED, name(0).bytes().to_vec()));
    assert!(!listed.iter().any(|(_, entry)| entry == name(1).bytes()));
}

/// A5: a T1 creation over a stale locator the record listed writes the list once
/// for it, overwrites the locator, and leaves the stale name listed.
#[test]
fn a_t1_creation_over_a_listed_stale_locator_writes_the_list_once() {
    let profile = Profile::new();
    std::fs::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(0)),
    )
    .unwrap();
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();

    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    files.create_t1(attempt, &key_file(0x10)).unwrap();

    assert_eq!(
        steps.order(),
        [
            Step::Superseded,
            Step::Record,
            Step::LocatorWrite,
            Step::KeyFileCreate,
            Step::Retire
        ]
    );
    assert_eq!(
        entries(&profile.database),
        [(SUPERSEDED, name(0).bytes().to_vec())]
    );
    assert_eq!(
        t1_locator_payload(&profile.database).as_deref(),
        Some(name(1).bytes())
    );
}

/// A6, mutant q25: a stale locator that appeared after the record is listed by
/// the T1 creation before it writes; a listing that fails writes nothing and
/// keeps the attempt listed.
#[test]
fn a_t1_creation_whose_stale_locator_appeared_after_the_record_lists_it_before_it_writes() {
    let profile = Profile::new();
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    std::fs::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(0)),
    )
    .unwrap();

    files.create_t1(attempt, &key_file(0x10)).unwrap();

    assert_eq!(
        steps.order(),
        [
            Step::Record,
            Step::Superseded,
            Step::LocatorWrite,
            Step::KeyFileCreate,
            Step::Retire
        ]
    );
    assert_eq!(
        entries(&profile.database),
        [(SUPERSEDED, name(0).bytes().to_vec())]
    );
    drop(lock);

    let profile = Profile::new();
    let steps = Steps::failing(Step::Superseded);
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    let attempt = files.record_attempt(&mut lock, prepared(1)).unwrap();
    std::fs::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(0)),
    )
    .unwrap();

    assert_eq!(
        files.create_t1(attempt, &key_file(0x10)),
        Err(StoreError::Io(io::ErrorKind::Other))
    );

    assert!(steps.writes().is_empty(), "nothing written");
    assert_eq!(listed(&profile.database), [name(1).bytes()]);
    assert_eq!(
        profile.read(".locator-10"),
        Some(t1_locator_bytes(&name(0)))
    );
    assert!(profile.read(".rootkey").is_none());
}

/// A7 (K9 case 0 moved here, holder 8/7 item 2): a record on a profile of another
/// kind whose locator of kind `0x10` is unusable writes nothing, so no T1 item is
/// made over it.
#[test]
fn a_record_on_a_profile_of_another_kind_with_an_unusable_t1_locator_writes_nothing() {
    for kind in [0x20, 0x01] {
        let profile = Profile::new();
        profile.profile_of_kind(kind);
        std::fs::write(t1_locator_path(&profile.database), b"left by a crash").unwrap();
        let steps = Steps::recording();
        let mut lock = profile.lock();

        assert_eq!(
            profile
                .files(&steps)
                .record_attempt(&mut lock, prepared(1))
                .err(),
            Some(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
            "{kind:#04x}"
        );

        assert_eq!(steps.order(), NO_STEP, "{kind:#04x}");
        assert!(!list_path(&profile.database).exists(), "{kind:#04x}");
    }
}

/// A8, mutant q24: under a key file of another kind the record only reads the
/// locator of kind `0x10`: a stray that decodes is not listed (no listing without
/// an unlock token) and stays for the stray path of the next unlock.
#[test]
fn a_record_on_a_profile_of_another_kind_lists_no_stale_name() {
    let profile = Profile::new();
    profile.profile_of_kind(0x20);
    std::fs::write(
        t1_locator_path(&profile.database),
        t1_locator_bytes(&name(7)),
    )
    .unwrap();
    let steps = Steps::recording();
    let mut lock = profile.lock();

    drop(
        profile
            .files(&steps)
            .record_attempt(&mut lock, prepared(1))
            .unwrap(),
    );

    assert_eq!(steps.order(), [Step::Record]);
    assert_eq!(
        entries(&profile.database),
        [(ATTEMPT, name(1).bytes().to_vec())]
    );
    assert_eq!(
        profile.read(".locator-10"),
        Some(t1_locator_bytes(&name(7)))
    );
}

/// A9: a record whose key file cannot be read writes nothing and mints no
/// attempt.
#[test]
fn a_record_whose_key_file_cannot_be_read_writes_nothing() {
    let profile = Profile::new();
    profile.profile_of_kind(0x20);
    let steps = Steps {
        key_file_reads_fail: true,
        ..Steps::recording()
    };
    let mut lock = profile.lock();

    assert_eq!(
        profile
            .files(&steps)
            .record_attempt(&mut lock, prepared(1))
            .err(),
        Some(StoreError::Io(io::ErrorKind::Other))
    );

    assert_eq!(steps.order(), NO_STEP);
    assert!(!list_path(&profile.database).exists());
}
