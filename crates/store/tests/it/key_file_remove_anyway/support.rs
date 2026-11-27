// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers of the remove-anyway tests: T1 names of another boot and of no
//! known boot, the profile on disk, the scripted credential store, and a file
//! system without the remove-anyway writer of the port.
//!
//! Holder file, written by the security lead: the owner may call these
//! helpers and does not edit them; the helpers its own tests need go in its own
//! module.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_platform::capability::Presence;
use pigeon_platform::key_files::{
    AttemptList, AttemptOrigin, KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt,
    StagingPromotion,
};
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NameBoot, NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason, boot_of_t1_name,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{
    FileSystem, KeyFile, KeyFiles, KindChanged, PlatformFiles, ProfileRemoved,
    RemoveAnywayConfirmation, RemoveAnywayReport, SupersededName,
};
use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Where the kernel names the boot this process runs in: the file the Secret
/// Service adapter reads its boot tag from.
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// The boot tag of this boot: the 32 lowercase hex digits of the kernel boot id.
pub(crate) fn this_boot_tag() -> String {
    let boot_id = std::fs::read_to_string(BOOT_ID_PATH).expect("a Linux kernel names its boot");
    boot_id.trim_end_matches('\n').replace('-', "")
}

/// The boot tag of another boot: this tag with its first digit changed.
fn another_boot_tag() -> String {
    let this = this_boot_tag();
    let first = if this.starts_with('0') { '1' } else { '0' };
    format!("{first}{}", this.get(1..).unwrap())
}

/// The canonical T1 locator of a name prepared in the boot `boot_tag` (spec
/// section 3.15.7: the prefix, the boot tag, the store tag made of a boot tag
/// and a stamp, then the stamp of the name), told apart by `serial`.
pub(crate) fn canonical_name(boot_tag: &str, serial: u8) -> KeyLocator {
    let store_tag = format!("{boot_tag}{:040x}", 0_u8);
    KeyLocator::new(format!("pigeon-swarm-t1:{boot_tag}{store_tag}{serial:040x}").into_bytes())
}

/// The name of an attempt prepared in another boot. Checked against the
/// platform predicate, so a test never rests on a name the product reads
/// otherwise.
pub(crate) fn of_another_boot(serial: u8) -> KeyLocator {
    let name = canonical_name(&another_boot_tag(), serial);
    assert_eq!(boot_of_t1_name(&name), NameBoot::AnotherBoot, "fixture");
    name
}

/// A name that is no canonical T1 locator at all: its boot cannot be told.
pub(crate) fn not_canonical(serial: u8) -> KeyLocator {
    let name = KeyLocator::new(vec![serial; 24]);
    assert_eq!(boot_of_t1_name(&name), NameBoot::Unknown, "fixture");
    name
}

/// A name of another boot with one byte more, a trailing NUL: its boot field
/// still reads as another boot to a loose parse, and the platform answers
/// [`NameBoot::Unknown`].
pub(crate) fn of_another_boot_with_a_trailing_nul(serial: u8) -> KeyLocator {
    let mut bytes = canonical_name(&another_boot_tag(), serial).bytes().to_vec();
    bytes.push(0);
    let name = KeyLocator::new(bytes);
    assert_eq!(boot_of_t1_name(&name), NameBoot::Unknown, "fixture");
    name
}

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

pub(crate) fn key_file(kind: u8) -> KeyFile {
    KeyFile {
        root_key: wrap_of_kind(kind),
        database_key: WrappedDatabaseKey::from_bytes(&[1; WrappedDatabaseKey::LEN]).unwrap(),
    }
}

/// The bytes of a key file of tier T2 (kind `0x20`, no locator) as the product
/// writes them, read from a profile made for that alone.
pub(crate) fn t2_key_file_bytes() -> Vec<u8> {
    let profile = Profile::new();
    let mut lock = profile.lock();
    profile
        .files(&PlatformFiles)
        .create(&mut lock, &key_file(0x20), None)
        .unwrap();
    profile.read(KEY_FILE).unwrap()
}

/// The suffixes of the files of a profile the tests read and write.
pub(crate) const ATTEMPT_LIST: &str = ".t1-attempts";
pub(crate) const KEY_FILE: &str = ".rootkey";
pub(crate) const T1_LOCATOR: &str = ".locator-10";

pub(crate) const ATTEMPT: AttemptOrigin = AttemptOrigin::Attempt;
pub(crate) const SUPERSEDED: AttemptOrigin = AttemptOrigin::SupersededLiveName;

/// An `(origin, name)` entry of an attempt list.
pub(crate) type Entry = (AttemptOrigin, Vec<u8>);

pub(crate) fn entry(origin: AttemptOrigin, name: &KeyLocator) -> Entry {
    (origin, name.bytes().to_vec())
}

pub(crate) const DELETED: Result<Removal, FactorSourceError> = Ok(Removal::Deleted);
pub(crate) const PENDING: Result<Removal, FactorSourceError> = Ok(Removal::AbsentPending);
/// The answer when no store is there: no bus, or no Secret Service at the first call.
pub(crate) const NO_SERVICE: Result<Removal, FactorSourceError> = Err(
    FactorSourceError::Temporary(TemporaryReason::ServiceUnavailable),
);
/// The answer of a store that was reached and did not finish: a stall or an owner
/// that left (spec section 3.15.5, Bounds).
pub(crate) const INTERRUPTED: Result<Removal, FactorSourceError> = Err(
    FactorSourceError::Temporary(TemporaryReason::ServiceInterrupted),
);

/// The report of a call that did nothing, for the struct update of each test.
pub(crate) const NOTHING: RemoveAnywayReport = RemoveAnywayReport {
    retired: 0,
    dropped: 0,
    kept_answering: 0,
    kept_adapter_fault: 0,
    kept_this_boot: 0,
    kept_unknown_boot: 0,
    kept_superseded: 0,
    kept_named_by_the_locator: 0,
};

/// A profile directory with `profile.db` in it (no file yet).
pub(crate) struct Profile {
    _directory: tempfile::TempDir,
    pub(crate) database: PathBuf,
}

impl Profile {
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        Self {
            _directory: directory,
            database,
        }
    }

    /// A T1 profile from the attempt `name`, through the attempt chain, with an
    /// empty list and no database file.
    pub(crate) fn t1(name: &KeyLocator) -> Self {
        let profile = Self::new();
        profile.create_t1(name);
        assert!(profile.entries().is_empty(), "fixture");
        profile
    }

    /// A T1 profile from the attempt `name` whose entry stays listed because the
    /// drop after both barriers failed (crash point c4): the
    /// name is live, protects the durable wrap, and is listed with origin `0x01`.
    pub(crate) fn t1_with_a_live_entry(name: &KeyLocator) -> Self {
        let profile = Self::new();
        let mut lock = profile.lock();
        let failing = WithoutTheWriter { retire_fails: true };
        let files = profile.files(&failing);
        let attempt = files
            .record_attempt(&mut lock, PreparedLocator::for_tests(name.clone()))
            .unwrap();
        files.create_t1(attempt, &key_file(0x10)).unwrap();
        drop(lock);
        assert_eq!(profile.entries(), [entry(ATTEMPT, name)], "fixture");
        profile
    }

    /// The database file and its sidecars, as a closed profile leaves them.
    pub(crate) fn with_database(self) -> Self {
        crate::test_files::write(&self.database, b"database").unwrap();
        for suffix in ["-wal", "-shm", "-journal"] {
            self.write(suffix, b"sidecar");
        }
        self
    }

    pub(crate) fn lock(&self) -> ProfileLock {
        ProfileLock::acquire(&self.database).unwrap()
    }

    pub(crate) fn files<'a>(&self, files: &'a dyn FileSystem) -> KeyFiles<'a> {
        KeyFiles::with_kdf_cost(&self.database, files, test_cost::policy()).unwrap()
    }

    pub(crate) fn path(&self, suffix: &str) -> PathBuf {
        let mut path = self.database.as_os_str().to_owned();
        path.push(suffix);
        PathBuf::from(path)
    }

    pub(crate) fn read(&self, suffix: &str) -> Option<Vec<u8>> {
        std::fs::read(self.path(suffix)).ok()
    }

    pub(crate) fn write(&self, suffix: &str, bytes: &[u8]) {
        crate::test_files::write(self.path(suffix), bytes).unwrap();
    }

    /// Removes the file of `suffix` by hand: a crash right after that removal.
    pub(crate) fn remove_file(&self, suffix: &str) {
        crate::test_files::remove_file(self.path(suffix)).unwrap();
    }

    /// Records the attempts `names`, in order, through the real file system.
    pub(crate) fn record(&self, names: &[&KeyLocator]) {
        let mut lock = self.lock();
        let files = self.files(&PlatformFiles);
        for name in names {
            drop(
                files
                    .record_attempt(&mut lock, PreparedLocator::for_tests((*name).clone()))
                    .unwrap(),
            );
        }
    }

    /// Records the attempt `name` and creates a T1 profile from it, through the
    /// real file system: its stale step runs first, as in the product.
    pub(crate) fn create_t1(&self, name: &KeyLocator) {
        let mut lock = self.lock();
        let files = self.files(&PlatformFiles);
        let attempt = files
            .record_attempt(&mut lock, PreparedLocator::for_tests(name.clone()))
            .unwrap();
        files.create_t1(attempt, &key_file(0x10)).unwrap();
    }

    /// The `(origin, name)` entries of the list, in order; empty with no list.
    pub(crate) fn entries(&self) -> Vec<Entry> {
        entries_of(&self.database)
    }

    /// The payload of the locator of kind `0x10`, if it decodes.
    pub(crate) fn t1_locator_payload(&self) -> Option<Vec<u8>> {
        match self.read(T1_LOCATOR)?.as_slice() {
            [1, 0x10, payload @ ..] => Some(payload.to_vec()),
            _ => None,
        }
    }

    /// A confirmed remove-anyway through `files` and `store` under a fresh lock.
    pub(crate) fn remove_anyway(
        &self,
        files: &dyn FileSystem,
        store: &Store,
    ) -> Result<RemoveAnywayReport, StoreError> {
        let mut lock = self.lock();
        self.files(files).remove_anyway(
            &mut lock,
            store,
            RemoveAnywayConfirmation::confirmed_by_the_user(),
        )
    }

    /// The removal of the profile through the real file system and `store`.
    pub(crate) fn remove_profile(&self, store: &Store) -> Result<ProfileRemoved, StoreError> {
        let mut lock = self.lock();
        self.files(&PlatformFiles).remove_profile(&mut lock, store)
    }

    /// The clearing of an incomplete creation through the real file system.
    pub(crate) fn clear(&self) -> Result<(), StoreError> {
        let mut lock = self.lock();
        self.files(&PlatformFiles)
            .clear_incomplete_creation(&mut lock)
    }

    /// The kind change away from T1 onto T2 through the real file system.
    pub(crate) fn change_to_t2(&self, store: &Store) -> Result<KindChanged, StoreError> {
        let mut lock = self.lock();
        self.files(&PlatformFiles)
            .change_kind(&mut lock, &wrap_of_kind(0x20), None, store)
    }
}

fn entries_of(database: &Path) -> Vec<Entry> {
    let mut path = database.as_os_str().to_owned();
    path.push(ATTEMPT_LIST);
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

/// A scripted `os-keychain` store: it records every name it is asked to remove,
/// answers the scripted outcomes in order, and counts the availability checks.
pub(crate) struct Store {
    answers: Mutex<VecDeque<Result<Removal, FactorSourceError>>>,
    asked: Mutex<Vec<Vec<u8>>>,
    available_asked: Mutex<usize>,
}

impl Store {
    pub(crate) fn answering(answers: &[Result<Removal, FactorSourceError>]) -> Self {
        Self {
            answers: Mutex::new(answers.iter().copied().collect()),
            asked: Mutex::new(Vec::new()),
            available_asked: Mutex::new(0),
        }
    }

    /// The names the store was asked to remove, in order.
    pub(crate) fn asked(&self) -> Vec<Vec<u8>> {
        self.asked.lock().unwrap().clone()
    }

    /// How often the store was asked whether it is there.
    pub(crate) fn available_asked(&self) -> usize {
        *self.available_asked.lock().unwrap()
    }
}

impl OpenedForTests for Store {}

impl FactorSource for Store {
    fn kind(&self) -> FactorKind {
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        *self.available_asked.lock().unwrap() += 1;
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        panic!("a remove-anyway never prepares a name");
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("a remove-anyway never creates an item");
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
        panic!("a remove-anyway never reads a value");
    }
}

/// The real file system for every method of the port but
/// `FileSystem::remove_attempts_anyway`, which keeps its default body: a double
/// written before that method existed, or one that never overrides it. With
/// `retire_fails`, `retire_attempts` fails with nothing written.
pub(crate) struct WithoutTheWriter {
    pub(crate) retire_fails: bool,
}

impl FileSystem for WithoutTheWriter {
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
        if self.retire_fails {
            return Err(io::Error::other("a crash before the drop"));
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

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }
}
