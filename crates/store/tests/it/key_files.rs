// SPDX-License-Identifier: AGPL-3.0-only
//! The key files next to the database (ADR 0008 section 2.10): names, formats,
//! the reader's refusals, owner-only mode, and the kind-change write order
//! with a crash between every step.
//!
//! These tests are about files and their order, not about keys: the wrapped
//! root keys below are structurally valid wraps (the exact layout
//! `pigeon-crypto` reads) whose sealed part is never opened, so no derivation
//! is needed. The unlock path with real Argon2id and AES-GCM is in
//! `tests/it/database.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::kdf::cost::{KdfCost, test_cost};
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, WrappedRootKey, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_platform::capability::Presence;
use pigeon_platform::key_files::{
    KeyFileTarget, ReadError, StagingPromotion, TargetRole, is_owner_only, permission_bits,
    widen_permission_bits,
};
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NewKey, PreparedLocator, RawOutput, Removal,
};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_store::database::Database;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{
    FileSystem, KeyFile, KeyFiles, KindChanged, Locator, PlatformFiles, ProfileRemoved,
};

/// A password-mode wrap naming `kind` (mode 0x01 for a factor kind, 0x03 for
/// `none`), floor header, fixed nonce and sealed bytes.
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
        database_key: WrappedDatabaseKey::from_bytes(&[1; 61]).unwrap(),
    }
}

fn locator(kind: u8) -> Locator {
    Locator::new(kind, vec![kind; 284]).unwrap()
}

/// `<db>.rootkey`, derived here from the database path by the names of ADR
/// 0008 section 2.10: the store no longer hands out the path of the key file
/// (PS-865, finding E3), so no other module can rewrite or remove it by its
/// raw path. The test directories hold no symlink, so the path as spelled is
/// the canonical one the store names the files after.
fn key_file_path(database: &Path) -> PathBuf {
    sibling(database, ".rootkey")
}

/// `<db>.locator-<kk>`, derived the same way (PS-862).
fn locator_path(database: &Path, kind: u8) -> PathBuf {
    sibling(database, &format!(".locator-{kind:02x}"))
}

fn sibling(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Creates the key files of a new profile at `database` under its lock, taken
/// and released around the call, as a profile creation does. A locator of kind
/// `0x10` goes the T1 way (card PS-967): its payload is recorded in the attempt
/// list and the files are written from the attempt (`KeyFiles::create_t1`).
pub(crate) fn create(
    database: &Path,
    key_file: &KeyFile,
    locator: Option<&Locator>,
) -> Result<(), StoreError> {
    let mut lock = ProfileLock::acquire(database).unwrap();
    let files = KeyFiles::new(database, &PlatformFiles).unwrap();
    match locator {
        Some(locator) if locator.kind() == 0x10 => {
            let prepared = PreparedLocator::for_tests(KeyLocator::new(locator.payload().to_vec()));
            let attempt = files.record_attempt(&mut lock, prepared)?;
            files.create_t1(attempt, key_file)
        }
        _ => files.create(&mut lock, key_file, locator),
    }
}

/// The `os-keychain` source a kind change is given (card PS-843). It stands in for
/// the credential store, not for cryptography: it answers `Deleted` to every
/// removal and counts the calls; `never_asked` panics at any call, for a kind
/// change between other kinds, which asks the source nothing.
struct Keychain {
    asked_to_remove: AtomicUsize,
    may_be_asked: bool,
}

impl Keychain {
    const fn deleting() -> Self {
        Self {
            asked_to_remove: AtomicUsize::new(0),
            may_be_asked: true,
        }
    }

    const fn never_asked() -> Self {
        Self {
            asked_to_remove: AtomicUsize::new(0),
            may_be_asked: false,
        }
    }

    fn asked(&self) {
        assert!(
            self.may_be_asked,
            "a kind change between other kinds asks the source nothing"
        );
    }

    fn removals(&self) -> usize {
        self.asked_to_remove.load(Ordering::SeqCst)
    }
}

impl OpenedForTests for Keychain {}

impl FactorSource for Keychain {
    fn kind(&self) -> FactorKind {
        self.asked();
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        self.asked();
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        self.asked();
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        panic!("a kind change never prepares a name");
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("a kind change never creates an item");
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.asked();
        self.asked_to_remove.fetch_add(1, Ordering::SeqCst);
        Ok(Removal::Deleted)
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        panic!("a kind change never reads a value");
    }
}

#[test]
fn the_files_are_named_after_the_database_and_the_kind() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x01), Some(&locator(0x01))).unwrap();
    assert!(directory.path().join("profile.db.rootkey").exists());
    assert!(directory.path().join("profile.db.locator-01").exists());

    create(
        &directory.path().join("other.db"),
        &key_file(0x10),
        Some(&locator(0x10)),
    )
    .unwrap();
    assert!(directory.path().join("other.db.locator-10").exists());
}

#[test]
fn a_profile_reads_back_with_the_locator_of_its_kind_and_files_are_owner_only() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x01), Some(&locator(0x01))).unwrap();
    let (read, found) = files.read_for_unlock().unwrap();
    assert!(read == key_file(0x01));
    assert_eq!(found, Some(locator(0x01)));
    assert!(is_owner_only(&key_file_path(&database)).unwrap());
    assert!(is_owner_only(&locator_path(&database, 0x01)).unwrap());
    assert_eq!(
        create(&database, &key_file(0x01), Some(&locator(0x01))),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );
}

#[test]
fn a_password_only_profile_has_no_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    assert_eq!(
        create(&database, &key_file(0x20), Some(&locator(0x10))),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );
    create(&database, &key_file(0x20), None).unwrap();
    let (_, found) = files.read_for_unlock().unwrap();
    assert_eq!(found, None);
    assert_eq!(files.read_for_unlock().map(|_| ()), Ok(()));
}

#[test]
fn no_key_file_is_no_profile() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    assert_eq!(
        files.read_for_unlock().err(),
        Some(StoreError::KeyFile(KeyFileError::NoProfile))
    );
}

/// ADR 0008 section 2.10: a missing, oversized, truncated, unknown-version or
/// wrong-kind locator is key loss, and the reader deletes nothing.
#[test]
fn an_unusable_locator_is_key_loss_and_nothing_is_deleted() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let path = locator_path(&database, 0x10);
    let mut oversized = vec![1, 0x10];
    oversized.resize(4097, 0);
    for content in [
        Vec::new(),
        vec![1],
        vec![2, 0x10, 9],
        vec![1, 0x01, 9],
        oversized,
    ] {
        std::fs::write(&path, &content).unwrap();
        assert_eq!(
            files.read_for_unlock().err(),
            Some(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
            "{:?}",
            &content[..content.len().min(3)]
        );
        assert!(
            path.exists() && key_file_path(&database).exists(),
            "nothing deleted"
        );
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        files.read_for_unlock().err(),
        Some(StoreError::KeyFile(KeyFileError::LocatorUnusable))
    );
    // A locator of another kind does not stand in for the missing one.
    std::fs::write(locator_path(&database, 0x01), [1, 0x01, 7]).unwrap();
    assert_eq!(
        files.read_for_unlock().err(),
        Some(StoreError::KeyFile(KeyFileError::LocatorUnusable))
    );
}

#[test]
fn a_malformed_key_file_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    for content in [Vec::new(), vec![1; 10], vec![1; 157]] {
        std::fs::write(key_file_path(&database), &content).unwrap();
        assert_eq!(
            files.read_for_unlock().err(),
            Some(StoreError::KeyFile(KeyFileError::KeyFileMalformed))
        );
    }
}

/// A profile with a valid key file of `kind`, and the stored bytes.
fn stored_key_file(kind: u8) -> (tempfile::TempDir, Vec<u8>, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let locator = (kind != 0x20).then(|| locator(kind));
    create(&database, &key_file(kind), locator.as_ref()).unwrap();
    let path = key_file_path(&database);
    let bytes = std::fs::read(&path).unwrap();
    (directory, bytes, path)
}

/// Replaces the key file with `bytes` and returns what the reader says.
fn read_error_with(bytes: &[u8], path: &Path) -> Option<StoreError> {
    std::fs::write(path, bytes).unwrap();
    let directory = path.parent().unwrap();
    KeyFiles::new(&directory.join("profile.db"), &PlatformFiles)
        .unwrap()
        .read_for_unlock()
        .err()
}

/// ADR 0012 AG3: a key file version below the floor has its own
/// error, and the version is read before the length and before any wrap.
#[test]
fn a_key_file_version_below_the_floor_is_refused_with_its_own_error() {
    let (_directory, bytes, path) = stored_key_file(0x20);
    let mut below = bytes.clone();
    below[0] = 0;
    assert_eq!(
        read_error_with(&below, &path),
        Some(StoreError::KeyFile(KeyFileError::KeyFileVersionBelowFloor))
    );
    assert_eq!(
        read_error_with(&[0], &path),
        Some(StoreError::KeyFile(KeyFileError::KeyFileVersionBelowFloor))
    );
    let huge = vec![0; pigeon_store::key_files::KEY_FILE_MAX_LEN];
    assert_eq!(
        read_error_with(&huge, &path),
        Some(StoreError::KeyFile(KeyFileError::KeyFileVersionBelowFloor))
    );
}

/// ADR 0012 AG4: a newer key file version has its own error,
/// distinct from the floor one, for any length up to `KEY_FILE_MAX_LEN`.
#[test]
fn an_unknown_newer_key_file_version_is_refused_with_its_own_error() {
    let (_directory, bytes, path) = stored_key_file(0x20);
    for version in [2_u8, 3, 0x80, 0xff] {
        let mut newer = bytes.clone();
        newer[0] = version;
        assert_eq!(
            read_error_with(&newer, &path),
            Some(StoreError::KeyFile(KeyFileError::KeyFileVersionUnknown)),
            "version {version}"
        );
        assert_eq!(
            read_error_with(&[version], &path),
            Some(StoreError::KeyFile(KeyFileError::KeyFileVersionUnknown))
        );
        let huge = vec![version; pigeon_store::key_files::KEY_FILE_MAX_LEN];
        assert_eq!(
            read_error_with(&huge, &path),
            Some(StoreError::KeyFile(KeyFileError::KeyFileVersionUnknown))
        );
    }
}

/// A file above `KEY_FILE_MAX_LEN` is refused by the bounded read before its
/// version can be read, so a larger newer file reports malformed.
#[test]
fn a_newer_key_file_above_the_size_cap_reports_malformed() {
    let (_directory, _bytes, path) = stored_key_file(0x20);
    let huge = vec![2; pigeon_store::key_files::KEY_FILE_MAX_LEN + 1];
    assert_eq!(
        read_error_with(&huge, &path),
        Some(StoreError::KeyFile(KeyFileError::KeyFileMalformed))
    );
}

/// The wraps inside keep their own version errors: a root key or database key
/// of another version is not "malformed" (ADR 0012 AG3/AG4).
#[test]
fn a_wrap_inside_the_key_file_keeps_its_own_version_error() {
    let (_directory, bytes, path) = stored_key_file(0x20);
    let database_key_at = bytes.len() - WrappedDatabaseKey::LEN;
    for (offset, version, expected) in [
        (1, 0, LocalProtectionError::FormatVersionBelowFloor),
        (1, 2, LocalProtectionError::FormatVersionUnknown),
        (
            database_key_at,
            0,
            LocalProtectionError::FormatVersionBelowFloor,
        ),
        (
            database_key_at,
            2,
            LocalProtectionError::FormatVersionUnknown,
        ),
    ] {
        let mut edited = bytes.clone();
        edited[offset] = version;
        assert_eq!(
            read_error_with(&edited, &path),
            Some(StoreError::Protection(expected)),
            "offset {offset} version {version}"
        );
    }
}

/// A key file of the current version still reads (the control of the tests
/// above: only the version byte differs).
#[test]
fn the_current_key_file_version_reads() {
    let (directory, bytes, path) = stored_key_file(0x20);
    assert_eq!(bytes[0], 1);
    assert_eq!(read_error_with(&bytes, &path), None);
    drop(directory);
}

#[test]
fn a_locator_payload_is_capped_and_only_t0_and_t1_have_one() {
    assert!(Locator::new(0x01, vec![0; 4094]).is_ok());
    assert_eq!(
        Locator::new(0x01, vec![0; 4095]),
        Err(StoreError::KeyFile(KeyFileError::LocatorUnusable))
    );
    for kind in [0x00, 0x05, 0x20, 0xff] {
        assert_eq!(
            Locator::new(kind, vec![1]),
            Err(StoreError::KeyFile(KeyFileError::LocatorUnusable))
        );
    }
}

/// The real file system, except that the mutating operation number
/// `crash_at` (0-based) fails without happening, like a crash before it.
struct CrashingFiles {
    crash_at: usize,
    operations: Cell<usize>,
}

impl CrashingFiles {
    fn step(&self) -> io::Result<()> {
        let now = self.operations.get();
        self.operations.set(now + 1);
        if now == self.crash_at {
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
        self.step()?;
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.step()?;
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.step()?;
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.step()?;
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// ADR 0008 section 2.10 "Changing the kind": a crash before step 1, between
/// 1 and 2, and between 2 and 3 always leaves a key file whose kind has its
/// locator; the stray locator stays (it goes only after a real unlock under
/// the file's kind, PS-247: `tests/it/database.rs`,
/// `the_locators_of_other_kinds_go_only_after_an_unlock_under_the_stored_kind`).
/// After step 2 a failure is no error (card PS-843, holder SL-HOLD-PS843-r2 2/6
/// W5): the old locator that could not go is reported as `OldFactorKept`, and its
/// name is already listed, so the source is asked to remove nothing before it.
#[test]
fn a_crash_between_any_two_steps_of_a_kind_change_leaves_an_openable_pair() {
    // T1 (0x10) to T0 (0x01): (0) write locator-01, (1) write rootkey, (2) remove locator-10.
    for (crash_at, expected_kind) in [(0, 0x10), (1, 0x10), (2, 0x01), (usize::MAX, 0x01)] {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();

        let crashing = CrashingFiles {
            crash_at,
            operations: Cell::new(0),
        };
        let mut profile_lock = ProfileLock::acquire(&database).unwrap();
        let source = Keychain::deleting();
        let result = KeyFiles::new(&database, &crashing).unwrap().change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
            &source,
        );
        match crash_at {
            0 | 1 => assert!(result.is_err(), "crash at {crash_at}"),
            2 => assert_eq!(result, Ok(KindChanged::OldFactorKept)),
            _ => assert_eq!(result, Ok(KindChanged::Complete)),
        }
        assert_eq!(
            source.removals(),
            usize::from(crash_at == usize::MAX),
            "crash at {crash_at}"
        );

        let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
        let (read, found) = files.read_for_unlock().unwrap();
        assert_eq!(read.factor_kind(), expected_kind, "crash at {crash_at}");
        assert_eq!(found.map(|locator| locator.kind()), Some(expected_kind));

        // Nothing is removed by the crash or by the read (section 2.3 rule 1).
        // A crash after step (0) and before step (2) completes leaves the stray.
        let stray_left = matches!(crash_at, 1 | 2);
        let other = if expected_kind == 0x01 { 0x10 } else { 0x01 };
        assert!(locator_path(&database, expected_kind).exists());
        assert_eq!(
            locator_path(&database, other).exists(),
            stray_left,
            "crash at {crash_at}"
        );
    }
}

#[test]
fn a_move_from_password_only_to_a_factor_and_back_keeps_the_order() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    files
        .create(&mut profile_lock, &key_file(0x20), None)
        .unwrap();
    let source = Keychain::never_asked();
    assert_eq!(
        files.change_kind(&mut profile_lock, &wrap_of_kind(0x20), None, &source),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch)),
        "no change"
    );
    assert_eq!(
        files.change_kind(&mut profile_lock, &wrap_of_kind(0x01), None, &source),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch)),
        "locator missing"
    );
    assert_eq!(
        files.change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
            &source
        ),
        Ok(KindChanged::Complete)
    );
    assert_eq!(files.read_for_unlock().unwrap().0.factor_kind(), 0x01);
    assert_eq!(
        files.change_kind(&mut profile_lock, &wrap_of_kind(0x20), None, &source),
        Ok(KindChanged::Complete)
    );
    assert_eq!(files.read_for_unlock().unwrap().1, None);
    assert!(!locator_path(&database, 0x01).exists());
}

#[test]
fn replacing_the_root_key_keeps_the_kind_and_the_database_key() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    files
        .create(&mut profile_lock, &key_file(0x20), None)
        .unwrap();
    let stored_database_key = files.read_for_unlock().unwrap().0.database_key;
    assert_eq!(
        files.replace_root_key(&mut profile_lock, &wrap_of_kind(0x10)),
        Err(StoreError::KeyFile(KeyFileError::KindMismatch))
    );

    // A different root-key wrap of the same kind: only the root key changes.
    let mut bytes = wrap_of_kind(0x20).to_bytes();
    bytes[40] ^= 0xff;
    let new_root = WrappedRootKey::from_bytes(&bytes).unwrap();
    files
        .replace_root_key(&mut profile_lock, &new_root)
        .unwrap();
    let (read, _) = files.read_for_unlock().unwrap();
    assert!(read.root_key == new_root);
    assert!(
        read.database_key == stored_database_key,
        "the database key is carried over"
    );
}

#[test]
fn a_kind_change_keeps_the_database_key() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let mut original = key_file(0x20);
    original.database_key =
        WrappedDatabaseKey::from_bytes(&[[1].as_slice(), &[0x5a; 60]].concat()).unwrap();
    files.create(&mut profile_lock, &original, None).unwrap();
    assert_eq!(
        files.change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
            &Keychain::never_asked()
        ),
        Ok(KindChanged::Complete)
    );
    assert!(files.read_for_unlock().unwrap().0.database_key == original.database_key);
}

#[test]
fn a_database_path_without_a_file_name_is_refused() {
    for path in ["..", "/"] {
        assert_eq!(
            KeyFiles::new(Path::new(path), &PlatformFiles)
                .err()
                .map(|_| ()),
            Some(())
        );
    }
    assert!(matches!(
        KeyFiles::new(Path::new(".."), &PlatformFiles),
        Err(StoreError::KeyFile(KeyFileError::InvalidPath))
    ));
}

#[test]
fn creating_over_an_existing_key_file_is_refused_and_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    let before = std::fs::read(key_file_path(&database)).unwrap();
    assert_eq!(
        create(&database, &key_file(0x20), None),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );
    assert_eq!(std::fs::read(key_file_path(&database)).unwrap(), before);
}

/// Review SL-R-PS021 r3 (MEDIUM): creating again over an existing T0/T1
/// profile of the same kind fails before any write, so the live locator, the
/// only way back to the hardware key, keeps its bytes.
#[test]
fn creating_again_never_touches_the_live_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x01), Some(&locator(0x01))).unwrap();
    let locator_before = std::fs::read(locator_path(&database, 0x01)).unwrap();
    let key_file_before = std::fs::read(key_file_path(&database)).unwrap();

    let other_payload = Locator::new(0x01, vec![0x77; 100]).unwrap();
    assert_eq!(
        create(&database, &key_file(0x01), Some(&other_payload)),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );
    assert_eq!(
        std::fs::read(locator_path(&database, 0x01)).unwrap(),
        locator_before
    );
    assert_eq!(
        std::fs::read(key_file_path(&database)).unwrap(),
        key_file_before
    );
    // An unreadable or oversized key file also counts as an existing profile.
    std::fs::write(key_file_path(&database), vec![0; 4096]).unwrap();
    assert_eq!(
        create(&database, &key_file(0x01), Some(&other_payload)),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );
    assert_eq!(
        std::fs::read(locator_path(&database, 0x01)).unwrap(),
        locator_before
    );
}

/// A locator left by a creation that crashed before its key file is replaced
/// by the next creation (no key file names it); its name is listed first, so its
/// item is not lost (card PS-963, holder SL-HOLD-PS963-r2 8/7 item 2).
#[test]
fn a_crashed_creation_leaves_a_locator_that_the_next_creation_replaces() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    std::fs::write(locator_path(&database, 0x10), [1, 0x10, 1, 2, 3]).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    assert_eq!(files.read_for_unlock().unwrap().1, Some(locator(0x10)));
    assert_eq!(listed_names(&database), [vec![1, 2, 3]]);
}

/// The names the attempt list of `database` holds, in order; empty with no list.
fn listed_names(database: &Path) -> Vec<Vec<u8>> {
    let Ok(bytes) = std::fs::read(sibling(database, ".t1-attempts")) else {
        return Vec::new();
    };
    pigeon_platform::key_files::AttemptList::decode(&bytes)
        .unwrap()
        .entries()
        .iter()
        .map(|entry| entry.name().bytes().to_vec())
        .collect()
}

/// PS-248 (ADR 0008 section 2.10): a wider mode is not refused at read; the
/// key file and the locator of its kind are listed once, and only the caller's
/// explicit [`KeyFiles::restrict_to_owner`] after a successful unlock sets
/// them back to 0600.
#[test]
fn a_wider_mode_is_listed_and_restricted_only_on_request() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    for path in [key_file_path(&database), locator_path(&database, 0x10)] {
        if !widen_permission_bits(&path).unwrap() {
            // No permission bits to widen here: the profile ACL protects them.
            return;
        }
    }

    assert_eq!(files.read_for_unlock().unwrap().0.factor_kind(), 0x10);
    let reported = files.owner_only_modes(0x10);
    assert_eq!(reported.len(), 2);
    assert_eq!(
        reported.first().map(|(file, _)| file.to_string()),
        Some(key_file_path(&database).display().to_string())
    );
    assert_eq!(
        reported.last().map(|(file, _)| file.to_string()),
        Some(locator_path(&database, 0x10).display().to_string())
    );
    assert!(
        reported
            .iter()
            .all(|(_, owner_only)| owner_only == &Ok(false)),
        "still wide: {reported:?}"
    );
    assert!(
        !is_owner_only(&key_file_path(&database)).unwrap(),
        "still wide"
    );
    assert_eq!(permission_bits(&key_file_path(&database)).unwrap(), 0o644);

    files.restrict_to_owner(0x10).unwrap();

    assert!(
        files
            .owner_only_modes(0x10)
            .iter()
            .all(|(_, owner_only)| owner_only == &Ok(true)),
        "not tightened"
    );
    assert!(is_owner_only(&key_file_path(&database)).unwrap());
    assert_eq!(permission_bits(&key_file_path(&database)).unwrap(), 0o600);
    assert!(is_owner_only(&locator_path(&database, 0x10)).unwrap());
    assert_eq!(
        permission_bits(&locator_path(&database, 0x10)).unwrap(),
        0o600
    );
}

/// Card PS-862 (review SL-PS862): the mode report names both files of a
/// kind with a locator (the key file, then the locator) and only the key file
/// for T2, as shown text: a `ReportedKeyFile` is displayed, not a path to act
/// on.
#[test]
fn the_mode_report_shows_the_key_file_and_the_locator_of_the_kind() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();

    let reported = files.owner_only_modes(0x10);
    let shown: Vec<String> = reported.iter().map(|(file, _)| file.to_string()).collect();
    assert_eq!(
        shown,
        [
            key_file_path(&database).display().to_string(),
            locator_path(&database, 0x10).display().to_string(),
        ]
    );
    assert!(
        reported
            .iter()
            .all(|(_, owner_only)| owner_only == &Ok(true)),
        "{reported:?}"
    );

    let password_only = files.owner_only_modes(0x20);
    let shown: Vec<String> = password_only
        .iter()
        .map(|(file, _)| file.to_string())
        .collect();
    assert_eq!(shown, [key_file_path(&database).display().to_string()]);
}

/// The real file system except that tightening `refused` fails; every other
/// path is still tightened, which is what the caller must observe.
struct OnePathUntightenable {
    refused: PathBuf,
    tightened: Cell<usize>,
}

impl FileSystem for OnePathUntightenable {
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

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        if path == self.refused {
            return Err(io::Error::other("the mode cannot be changed"));
        }
        self.tightened.set(self.tightened.get() + 1);
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// Review PS-248 finding 2: a key file that cannot be tightened must not skip
/// the locator of its kind, and the first error still reaches the caller.
#[test]
fn a_failed_restrict_of_the_key_file_still_tightens_the_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    for path in [key_file_path(&database), locator_path(&database, 0x10)] {
        if !widen_permission_bits(&path).unwrap() {
            // No permission bits to widen here: the profile ACL protects them.
            return;
        }
    }
    let key_file = key_file_path(&database);
    let refusing = OnePathUntightenable {
        refused: key_file.clone(),
        tightened: Cell::new(0),
    };
    let files = KeyFiles::new(&directory.path().join("profile.db"), &refusing).unwrap();

    assert_eq!(
        files.restrict_to_owner(0x10),
        Err(StoreError::Io(io::ErrorKind::Other)),
        "the first error is returned"
    );
    assert_eq!(refusing.tightened.get(), 1, "the locator was skipped");
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o644,
        "the refused path changed"
    );
    assert_eq!(
        permission_bits(&locator_path(&database, 0x10)).unwrap(),
        0o600
    );
}

// ---- PS-862 (SL-PS842H): a kind change or re-wrap takes the lock of its database ----

/// The real file system, counting every call of every operation, reads
/// included: a refusal "before any read, write or remove" leaves it at zero.
/// The promotions of the staging database are counted on their own too (card
/// PS-880), so a refusal after the look at the database path can show that
/// the rename was never asked.
#[derive(Default)]
struct CountingFiles {
    calls: Cell<usize>,
    promotions: Cell<usize>,
}

impl CountingFiles {
    fn count(&self) {
        self.calls.set(self.calls.get() + 1);
    }
}

impl FileSystem for CountingFiles {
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
        PlatformFiles.remove(target)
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

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        self.count();
        self.promotions.set(self.promotions.get() + 1);
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// Two profiles side by side in one directory (`one.db` of kind T1 with its
/// locator, `two.db` likewise), each with the bytes of its files.
fn two_profiles_of_kind_t1(directory: &Path) -> [(PathBuf, Vec<Vec<u8>>); 2] {
    ["one.db", "two.db"].map(|name| {
        let database = directory.join(name);
        create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
        let bytes = files_of(&database);
        (database, bytes)
    })
}

/// The bytes of the key file and of every locator a profile could have.
fn files_of(database: &Path) -> Vec<Vec<u8>> {
    let mut paths = vec![key_file_path(database)];
    paths.extend([0x01, 0x02, 0x03, 0x04, 0x10].map(|kind| locator_path(database, kind)));
    paths
        .iter()
        .map(|path| std::fs::read(path).unwrap_or_default())
        .collect()
}

/// SL-PS842H holder (a)+(b): the lock of profile A does not let a kind change
/// of profile B through. The refusal comes before the key file is read, so
/// not one file operation happens and B's files stay byte for byte.
#[test]
fn a_kind_change_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let [(one, _), (two, two_before)] = two_profiles_of_kind_t1(directory.path());
    let mut lock_of_one = ProfileLock::acquire(&one).unwrap();
    let counting = CountingFiles::default();
    let files_of_two = KeyFiles::new(&two, &counting).unwrap();

    assert_eq!(
        files_of_two.change_kind(
            &mut lock_of_one,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
            &Keychain::never_asked()
        ),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    assert!(files_of(&two) == two_before, "the files of two.db stay");
}

/// Card PS-862 criterion 3: a re-wrap with the lock of another database is
/// refused the same way, before any file operation.
#[test]
fn a_root_key_replacement_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let [(one, _), (two, two_before)] = two_profiles_of_kind_t1(directory.path());
    let mut lock_of_one = ProfileLock::acquire(&one).unwrap();
    let counting = CountingFiles::default();
    let files_of_two = KeyFiles::new(&two, &counting).unwrap();

    assert_eq!(
        files_of_two.replace_root_key(&mut lock_of_one, &wrap_of_kind(0x10)),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    assert!(files_of(&two) == two_before, "the files of two.db stay");
}

/// The lock of a database in another directory is refused too (a profile of
/// the same name elsewhere).
#[test]
fn a_kind_change_with_the_lock_of_a_same_named_database_elsewhere_is_refused() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let database = second.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    let mut lock_elsewhere = ProfileLock::acquire(&first.path().join("profile.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting).unwrap().change_kind(
            &mut lock_elsewhere,
            &wrap_of_kind(0x10),
            Some(&locator(0x10)),
            &Keychain::never_asked(),
        ),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0);
}

/// The real file system that, at every read, tries to take the lock of
/// `database` the way a second process (or a second `Profile`) would, and
/// records whether it was refused because the lock is held.
struct SecondOpener {
    database: PathBuf,
    refused_while_running: RefCell<Vec<bool>>,
}

impl FileSystem for SecondOpener {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.try_a_second_lock();
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.try_a_second_lock();
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

impl SecondOpener {
    fn try_a_second_lock(&self) {
        let second = ProfileLock::acquire(&self.database);
        self.refused_while_running
            .borrow_mut()
            .push(matches!(second, Err(LockError::AlreadyHeld)));
    }
}

/// Card PS-862 criterion 3 (SL-PS842H follow-up, MEDIUM): the race it closes
/// is a re-wrap that read kind K, then a kind change from K that removed the
/// locator of K, then the re-wrap writing a key file of kind K again, which no
/// locator opens. Both calls now need the one lock of the database: while the
/// re-wrap runs (from its read to its write), no second handle of this or
/// another process can take that lock, and a lock of another database is
/// refused (tests above), so no kind change can run in between.
#[test]
fn no_second_lock_of_the_database_can_be_taken_while_a_root_key_replacement_runs() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let second_opener = SecondOpener {
        database: database.clone(),
        refused_while_running: RefCell::new(Vec::new()),
    };

    KeyFiles::new(&database, &second_opener)
        .unwrap()
        .replace_root_key(&mut profile_lock, &wrap_of_kind(0x10))
        .unwrap();

    let attempts = second_opener.refused_while_running.into_inner();
    assert!(!attempts.is_empty(), "the re-wrap read its key file");
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let (read, found) = files.read_for_unlock().unwrap();
    assert_eq!(read.factor_kind(), 0x10);
    assert_eq!(found, Some(locator(0x10)), "the kind keeps its locator");
}

/// The same for a kind change: while it runs, no second lock of its database
/// exists, so no re-wrap or locator removal can run in between.
#[test]
fn no_second_lock_of_the_database_can_be_taken_while_a_kind_change_runs() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let second_opener = SecondOpener {
        database: database.clone(),
        refused_while_running: RefCell::new(Vec::new()),
    };

    let source = Keychain::deleting();
    assert_eq!(
        KeyFiles::new(&database, &second_opener)
            .unwrap()
            .change_kind(
                &mut profile_lock,
                &wrap_of_kind(0x01),
                Some(&locator(0x01)),
                &source
            ),
        Ok(KindChanged::Complete)
    );
    assert_eq!(source.removals(), 1, "the old item goes");

    let attempts = second_opener.refused_while_running.into_inner();
    assert!(!attempts.is_empty(), "the kind change read its key file");
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
}

// ---- PS-865 (SL-HOLD865): creation and removal take the lock of their database ----

/// Makes `link` a symbolic link to `target` with the system's `ln -s`, so this
/// crate carries no platform cfg (spec section 2.2). `false` where the system
/// has no `ln` (Windows): the caller then has nothing to check and returns.
fn symlink(target: &str, link: &Path) -> bool {
    match std::process::Command::new("ln")
        .arg("-s")
        .arg(target)
        .arg(link)
        .status()
    {
        Ok(status) => {
            assert!(status.success(), "ln -s failed: {status}");
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => panic!("ln -s could not run: {error}"),
    }
}

/// Card PS-865 finding E4: the creation of the key files takes the lock of its
/// database too, and the lock of another one is refused before the key file is
/// even read.
#[test]
fn a_creation_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let two = directory.path().join("two.db");
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&two, &counting).unwrap().create(
            &mut lock_of_one,
            &key_file(0x10),
            Some(&locator(0x10)),
        ),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    assert!(!key_file_path(&two).exists());
    assert!(!locator_path(&two, 0x10).exists());
}

/// A profile of kind T1 at `database` with a database file, its three
/// `SQLite` sidecars, and a stray locator of T0 a crashed kind change left.
fn profile_with_every_file(database: &Path) {
    create(database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    std::fs::write(database, b"database").unwrap();
    for suffix in ["-wal", "-shm", "-journal"] {
        std::fs::write(sibling(database, suffix), b"sidecar").unwrap();
    }
    std::fs::write(locator_path(database, 0x01), [1, 0x01, 7]).unwrap();
}

/// Every file of a profile at `database` that is still there, by suffix
/// (`""` for the database itself), the lock sidecar included.
fn files_left(database: &Path) -> Vec<String> {
    let name = database.file_name().unwrap().to_str().unwrap().to_owned();
    let mut left: Vec<String> = std::fs::read_dir(database.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter_map(|entry| entry.strip_prefix(&name).map(str::to_owned))
        .collect();
    left.sort();
    left
}

/// Card PS-865 findings E5 and E6: the removal takes the database, its
/// sidecars, the key file and the locator of every kind, and leaves the lock
/// sidecar.
#[test]
fn removing_a_profile_removes_every_file_but_the_lock_sidecar() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_with_every_file(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();

    assert_eq!(
        KeyFiles::new(&database, &PlatformFiles)
            .unwrap()
            .remove_profile(&mut profile_lock, &Keychain::deleting()),
        Ok(ProfileRemoved::Complete)
    );

    assert_eq!(files_left(&database), [".lock"]);
}

/// The removal with the lock of another database is refused before any file
/// operation, and every file of the profile stays.
#[test]
fn removing_a_profile_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two.db");
    profile_with_every_file(&database);
    let before = files_left(&database);
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .remove_profile(&mut lock_of_one, &Keychain::never_asked()),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    assert_eq!(files_left(&database), before);
}

/// The real file system that records the role of every removal, in order, and
/// fails the removal of `fails` (a suffix, `""` for the database itself).
struct RecordingRemovals {
    fails: &'static str,
    removed: RefCell<Vec<String>>,
}

impl RecordingRemovals {
    fn failing(fails: &'static str) -> Self {
        Self {
            fails,
            removed: RefCell::new(Vec::new()),
        }
    }
}

/// The suffix a target names, `""` for the database itself.
fn suffix_of(target: &KeyFileTarget<'_>) -> String {
    match target.role() {
        TargetRole::Database => String::new(),
        TargetRole::Sibling(file) => file.suffix(),
    }
}

impl FileSystem for RecordingRemovals {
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
        let suffix = suffix_of(&target);
        let refused = suffix == self.fails;
        self.removed.borrow_mut().push(suffix);
        if refused {
            return Err(io::Error::other("refused by the test"));
        }
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// Removes the profile at `database` through `files` under its lock, with a
/// source that removes its T1 item (card PS-963).
fn remove_through(database: &Path, files: &dyn FileSystem) -> Result<ProfileRemoved, StoreError> {
    let mut profile_lock = ProfileLock::acquire(database).unwrap();
    KeyFiles::new(database, files)
        .unwrap()
        .remove_profile(&mut profile_lock, &Keychain::deleting())
}

/// The order of the module documentation of the removal: the database files,
/// then the key file, then the locators.
#[test]
fn the_database_files_go_first_then_the_key_file_then_every_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_with_every_file(&database);
    let recording = RecordingRemovals::failing("nothing fails");

    assert_eq!(
        remove_through(&database, &recording),
        Ok(ProfileRemoved::Complete)
    );

    assert_eq!(
        recording.removed.into_inner(),
        [
            "",
            "-wal",
            "-shm",
            "-journal",
            ".rootkey",
            ".locator-01",
            ".locator-02",
            ".locator-03",
            ".locator-04",
            ".locator-10",
        ]
    );
}

/// Review SL-PS804 L3: a database file that cannot be removed keeps the key
/// file (and so every locator); every other database file is still tried.
#[test]
fn a_database_file_that_cannot_be_removed_keeps_the_key_file_and_every_locator() {
    for fails in ["", "-wal", "-journal"] {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        profile_with_every_file(&database);
        let recording = RecordingRemovals::failing(fails);

        let result = remove_through(&database, &recording);

        assert_eq!(
            result,
            Err(StoreError::Io(io::ErrorKind::Other)),
            "{fails:?}"
        );
        assert_eq!(
            recording.removed.into_inner(),
            ["", "-wal", "-shm", "-journal"],
            "every database file tried, nothing else: {fails:?}"
        );
        assert!(key_file_path(&database).exists(), "{fails:?}");
        assert!(locator_path(&database, 0x10).exists(), "{fails:?}");
    }
}

/// Card PS-865 finding E6: a locator removed while its key file stays is key
/// loss for T0 and T1, so a key file that cannot be removed keeps them all.
#[test]
fn a_key_file_that_cannot_be_removed_keeps_every_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_with_every_file(&database);
    let recording = RecordingRemovals::failing(".rootkey");

    let result = remove_through(&database, &recording);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::Other)));
    assert_eq!(
        recording.removed.into_inner().last().map(String::as_str),
        Some(".rootkey")
    );
    assert!(key_file_path(&database).exists());
    assert!(locator_path(&database, 0x10).exists());
    assert!(locator_path(&database, 0x01).exists());
}

/// A locator that cannot be removed does not stop the removal of the others;
/// the key file is gone, so the outcome reports the kept locator and is no
/// error (card PS-963, holder SL-HOLD-PS963-r2 3/7 H3r).
#[test]
fn a_locator_that_cannot_be_removed_does_not_keep_the_others() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_with_every_file(&database);
    let recording = RecordingRemovals::failing(".locator-01");

    let result = remove_through(&database, &recording);

    assert_eq!(result, Ok(ProfileRemoved::LocatorKept));
    assert!(!key_file_path(&database).exists());
    assert!(!locator_path(&database, 0x10).exists());
    assert!(locator_path(&database, 0x01).exists());
}

/// Card PS-865 finding E5: while a profile is removed, no second lock of its
/// database can be taken, so no other process opens or creates the profile
/// between two removals. The double tries at every read and every removal:
/// card PS-963 adds the reads of the T1 steps (pending list and locator `0x10`
/// before the files; key file, locator `0x10` and list at the listing; list and
/// key file at the clean-up) to the ten removals.
#[test]
fn no_second_lock_of_the_database_can_be_taken_while_a_profile_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_with_every_file(&database);
    let second_opener = SecondOpener {
        database: database.clone(),
        refused_while_running: RefCell::new(Vec::new()),
    };

    assert_eq!(
        remove_through(&database, &second_opener),
        Ok(ProfileRemoved::Complete)
    );

    let attempts = second_opener.refused_while_running.into_inner();
    assert_eq!(
        attempts.len(),
        17,
        "ten removals and seven reads, one attempt each"
    );
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
}

/// Card PS-865 finding E11: the key files are named after the canonical path
/// of the database, the base of the lock. Created through a symlinked file,
/// they are the files of its target, and both spellings read them.
#[test]
fn both_spellings_of_a_symlinked_database_name_one_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let link = directory.path().join("link.db");
    std::fs::write(&database, b"database").unwrap();
    if !symlink("profile.db", &link) {
        // No links on this platform: one spelling only.
        return;
    }

    create(&link, &key_file(0x10), Some(&locator(0x10))).unwrap();

    assert!(key_file_path(&database).exists());
    assert!(locator_path(&database, 0x10).exists());
    assert!(
        !key_file_path(&link).exists(),
        "no key file named after the link"
    );
    for spelling in [&database, &link] {
        let (read, found) = KeyFiles::new(spelling, &PlatformFiles)
            .unwrap()
            .read_for_unlock()
            .unwrap();
        assert_eq!(read.factor_kind(), 0x10);
        assert_eq!(found, Some(locator(0x10)));
    }
    assert_eq!(
        create(&database, &key_file(0x10), Some(&locator(0x10))),
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists)),
        "the other spelling sees the profile"
    );
}

/// The removal through the link removes the files of the target and leaves the
/// link itself (a dangling link afterwards, which no lock or key file accepts).
#[test]
fn a_removal_through_a_symlinked_database_removes_the_files_of_its_target() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let link = directory.path().join("link.db");
    profile_with_every_file(&database);
    if !symlink("profile.db", &link) {
        return;
    }

    assert_eq!(
        remove_through(&link, &PlatformFiles),
        Ok(ProfileRemoved::Complete)
    );

    assert_eq!(files_left(&database), [".lock"]);
    assert!(matches!(
        KeyFiles::new(&link, &PlatformFiles),
        Err(StoreError::KeyFile(KeyFileError::InvalidPath))
    ));
}

/// A dangling symlink is refused: naming the key files after the link would
/// strand them once the database lands on the target (finding E11).
#[test]
fn a_dangling_symlink_is_an_invalid_database_path() {
    let directory = tempfile::tempdir().unwrap();
    let link = directory.path().join("link.db");
    if !symlink("profile.db", &link) {
        return;
    }

    assert!(matches!(
        KeyFiles::new(&link, &PlatformFiles),
        Err(StoreError::KeyFile(KeyFileError::InvalidPath))
    ));
}

/// The cleanup of a creation that did not finish removes its key file and its
/// locators only while no database file is there (card PS-865).
#[test]
fn an_incomplete_creation_is_removed_only_while_no_database_file_is_there() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    std::fs::write(&database, b"database").unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();

    assert_eq!(
        files.clear_incomplete_creation(&mut profile_lock),
        Err(StoreError::DatabaseFile)
    );
    assert!(key_file_path(&database).exists());
    assert!(locator_path(&database, 0x10).exists());

    std::fs::remove_file(&database).unwrap();
    files.clear_incomplete_creation(&mut profile_lock).unwrap();
    // The name of the T1 locator is listed before its file goes (card PS-963).
    assert_eq!(files_left(&database), [".lock", ".t1-attempts"]);
    assert_eq!(listed_names(&database), [vec![0x10; 284]]);
}

/// The same cleanup with the lock of another database touches nothing.
#[test]
fn an_incomplete_creation_with_the_lock_of_another_database_is_refused_before_any_file_operation() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two.db");
    create(&database, &key_file(0x20), None).unwrap();
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .clear_incomplete_creation(&mut lock_of_one),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0);
    assert!(key_file_path(&database).exists());
}

/// A directory at the database path is no database (an activation whose rename
/// onto it failed): the key file of the creation that did not finish goes.
#[test]
fn an_incomplete_creation_beside_a_directory_of_the_database_name_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    std::fs::create_dir(&database).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();

    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .clear_incomplete_creation(&mut profile_lock)
        .unwrap();

    assert!(!key_file_path(&database).exists());
    assert!(database.is_dir(), "the directory is not touched");
}

/// Every entry of `directory`, sorted.
fn directory_listing(directory: &Path) -> Vec<String> {
    let mut listing: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    listing.sort();
    listing
}

/// Review SL-PS865 item 1: a database path named like a file beside another
/// profile (its key file, its lock sidecar, a locator, an `SQLite` sidecar) is
/// an invalid path before any file operation, and its lock cannot be taken
/// either, so no removal or creation can reach the files of the other
/// profile; every one of them stays.
#[test]
fn a_database_named_like_a_file_beside_another_profile_is_an_invalid_path() {
    let directory = tempfile::tempdir().unwrap();
    let victim = directory.path().join("profile.db");
    profile_with_every_file(&victim);
    let before = directory_listing(directory.path());

    for spelled in [
        sibling(&victim, ".rootkey"),
        sibling(&victim, ".Lock"),
        sibling(&victim, ".locator-10"),
        sibling(&victim, "-WAL"),
        directory.path().join("x-wal"),
    ] {
        let counting = CountingFiles::default();

        assert!(
            matches!(
                KeyFiles::new(&spelled, &counting),
                Err(StoreError::KeyFile(KeyFileError::InvalidPath))
            ),
            "{spelled:?}"
        );
        assert!(
            matches!(ProfileLock::acquire(&spelled), Err(LockError::Io(_))),
            "{spelled:?}"
        );
        assert_eq!(counting.calls.get(), 0, "{spelled:?}");
    }
    assert_eq!(directory_listing(directory.path()), before);
}

/// Review SL-PS865 item 1, exploit A: beside a profile `foo`, no profile
/// `foo-wal` can be made, whose removal would remove a file of `foo` under a
/// lock that is not the lock of `foo`.
#[test]
fn no_profile_can_be_named_like_the_sidecar_of_another_in_its_directory() {
    let directory = tempfile::tempdir().unwrap();
    let foo = directory.path().join("foo");
    profile_with_every_file(&foo);
    let foo_wal = directory.path().join("foo-wal");
    let before = directory_listing(directory.path());

    assert!(matches!(
        KeyFiles::new(&foo_wal, &PlatformFiles),
        Err(StoreError::KeyFile(KeyFileError::InvalidPath))
    ));
    assert!(ProfileLock::acquire(&foo_wal).is_err());
    assert_eq!(directory_listing(directory.path()), before);
}

// ---- PS-866 (SL-HOLD865 E7): the files of an activation, under the lock ----

/// `<db>.creating` and `<db>.creating-journal`, the staging database of an
/// activation and its journal, with the bytes given.
fn leave_staging_files(database: &Path) {
    std::fs::write(sibling(database, ".creating"), b"a half-written database").unwrap();
    std::fs::write(sibling(database, ".creating-journal"), b"its journal").unwrap();
}

/// The cleanup of an activation that did not finish removes its staging
/// database and the journal of it, the key file and every locator, under the
/// lock of the database; the lock sidecar stays, and the attempt list that names
/// the item of the T1 locator (card PS-963).
#[test]
fn clearing_an_incomplete_creation_removes_the_staging_files_the_key_file_and_every_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    leave_staging_files(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();

    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .clear_incomplete_creation(&mut profile_lock)
        .unwrap();

    assert_eq!(files_left(&database), [".lock", ".t1-attempts"]);
    assert_eq!(listed_names(&database), [vec![0x10; 284]]);
}

/// With the lock of another database the cleanup makes no call through the
/// file system port and every file of this profile stays, its staging files
/// included: holding some lock never removes the key file of another creator.
#[test]
fn clearing_with_the_lock_of_another_database_keeps_every_file_of_this_one() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two.db");
    create(&database, &key_file(0x20), None).unwrap();
    leave_staging_files(&database);
    let before = directory_listing(directory.path());
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .clear_incomplete_creation(&mut lock_of_one),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0);
    let mut expected = before;
    expected.push("one.db.lock".to_owned());
    expected.sort();
    assert_eq!(directory_listing(directory.path()), expected);
}

/// The real file system, except that the database path reads as `answer`
/// (review SL-PS865 INFO: the database check of the cleanup goes through the
/// port, so a double can make it fail).
struct DatabaseCheck {
    answer: fn() -> io::Result<bool>,
}

impl FileSystem for DatabaseCheck {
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

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn is_regular_file(&self, _path: &Path) -> io::Result<bool> {
        (self.answer)()
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// A database file that the port reports keeps the key file and the staging
/// files: they may be the files of the profile that database is.
#[test]
fn a_database_file_the_port_reports_keeps_the_key_file_and_the_staging_files() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    leave_staging_files(&database);
    let before = directory_listing(directory.path());
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let files = DatabaseCheck {
        answer: || Ok(true),
    };

    assert_eq!(
        KeyFiles::new(&database, &files)
            .unwrap()
            .clear_incomplete_creation(&mut profile_lock),
        Err(StoreError::DatabaseFile)
    );
    assert_eq!(directory_listing(directory.path()), before);
}

/// A database path that cannot be inspected is never taken for a free one:
/// the cleanup stops with nothing removed.
#[test]
fn a_database_path_the_port_cannot_inspect_stops_the_cleanup_with_nothing_removed() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    leave_staging_files(&database);
    let before = directory_listing(directory.path());
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let files = DatabaseCheck {
        answer: || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
    };

    assert_eq!(
        KeyFiles::new(&database, &files)
            .unwrap()
            .clear_incomplete_creation(&mut profile_lock),
        Err(StoreError::Io(io::ErrorKind::PermissionDenied))
    );
    assert_eq!(directory_listing(directory.path()), before);
}

/// The staging files of a creation go without its key file: what the creation
/// of a profile removes before and after it builds its database, with the key
/// file it has just made in place.
#[test]
fn removing_the_staging_files_keeps_the_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x20), None).unwrap();
    leave_staging_files(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();

    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .remove_staging(&mut profile_lock)
        .unwrap();

    assert_eq!(files_left(&database), [".lock", ".rootkey"]);
}

/// With the lock of another database no staging file goes and no call is
/// made through the port.
#[test]
fn removing_the_staging_files_with_the_lock_of_another_database_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two.db");
    leave_staging_files(&database);
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .remove_staging(&mut lock_of_one),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0);
    assert_eq!(files_left(&database), [".creating", ".creating-journal"]);
}

/// The staging database becomes the database in one rename, under the lock.
#[test]
fn promoting_the_staging_database_moves_it_onto_the_database_path() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    std::fs::write(sibling(&database, ".creating"), b"the built database").unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();

    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .promote_staging(&mut profile_lock)
        .unwrap();

    assert_eq!(std::fs::read(&database).unwrap(), b"the built database");
    assert_eq!(files_left(&database), ["", ".lock"]);
}

/// With the lock of another database nothing is renamed and no call is made
/// through the port.
#[test]
fn promoting_with_the_lock_of_another_database_moves_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("two.db");
    std::fs::write(sibling(&database, ".creating"), b"the built database").unwrap();
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .promote_staging(&mut lock_of_one),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(counting.calls.get(), 0);
    assert_eq!(files_left(&database), [".creating"]);
}

/// A database file that is already there is never replaced by the rename: it
/// is a profile, and the staging database stays for the cleanup. The refusal
/// comes before the port is asked for the rename (card PS-880).
#[test]
fn promoting_onto_a_database_file_is_refused_and_replaces_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    std::fs::write(&database, b"the database of someone else").unwrap();
    std::fs::write(sibling(&database, ".creating"), b"the built database").unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting)
            .unwrap()
            .promote_staging(&mut profile_lock),
        Err(StoreError::DatabaseFile)
    );
    assert_eq!(counting.promotions.get(), 0);
    assert_eq!(
        std::fs::read(&database).unwrap(),
        b"the database of someone else"
    );
    assert!(sibling(&database, ".creating").exists());
}

/// A database path that cannot be read is an error of the port, never a path
/// with no database on it: the cleanup removes a key file only after this
/// answer. A regular file as a parent directory fails with `ENOTDIR`, not with
/// `NotFound` (review SL-PS866 L1).
#[test]
fn a_database_path_that_cannot_be_read_is_an_error() {
    let directory = tempfile::tempdir().unwrap();
    let regular_file = directory.path().join("regular");
    std::fs::write(&regular_file, b"not a directory").unwrap();

    let answer = PlatformFiles.is_regular_file(&regular_file.join("profile.db"));

    assert!(answer.is_err(), "{answer:?}");
}

/// A key file that stays keeps its locators: a locator removed while its key
/// file stays is key loss for tiers T0 and T1 (review SL-PS866 L2).
#[test]
fn a_key_file_that_cannot_be_cleared_keeps_every_locator() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let recording = RecordingRemovals::failing(".rootkey");

    let result = KeyFiles::new(&database, &recording)
        .unwrap()
        .clear_incomplete_creation(&mut profile_lock);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::Other)));
    assert!(key_file_path(&database).exists());
    assert!(locator_path(&database, 0x10).exists());
    let removed = recording.removed.into_inner();
    assert!(
        !removed.iter().any(|suffix| suffix.starts_with(".locator")),
        "{removed:?}"
    );
}

/// A staging file that stays does not keep the key file of the creation that
/// did not finish, which would block the next attempt: the failure is reported
/// after the journal, the key file and the locators were cleared (review
/// SL-PS866 L3).
#[test]
fn a_staging_file_that_cannot_be_cleared_still_clears_the_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    leave_staging_files(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let recording = RecordingRemovals::failing(".creating");

    let result = KeyFiles::new(&database, &recording)
        .unwrap()
        .clear_incomplete_creation(&mut profile_lock);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::Other)));
    assert_eq!(
        files_left(&database),
        [".creating", ".lock", ".t1-attempts"]
    );
}

/// A staging database that stays does not keep its journal, which would lie
/// next to the staging database of the next creation (review SL-PS866 L3).
#[test]
fn a_staging_file_that_cannot_be_removed_still_tries_its_journal() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    leave_staging_files(&database);
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let recording = RecordingRemovals::failing(".creating");

    let result = KeyFiles::new(&database, &recording)
        .unwrap()
        .remove_staging(&mut profile_lock);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::Other)));
    assert_eq!(files_left(&database), [".creating", ".lock"]);
}

// ---- PS-868 (SL-PS866 F2): the store creates the staging database ----

/// Unknown memory: no advisory check and never a raise.
pub(crate) struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A real password-only root key and key file (Argon2id under `cost`,
/// AES-256-GCM). No doubles.
pub(crate) fn real_key_file_at(cost: KdfCost) -> (RootKey, KeyFile) {
    let password = Password::for_set(PASSWORD_OF_THE_REAL_CHAIN).unwrap();
    let (memory, clock, gate) = (
        UnknownMemory,
        ManualMonotonicClock::stepping(Duration::from_millis(1)),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: cost,
    };
    let (root_key, wrapped_root) = create_password_only(&password, &environment).unwrap();
    let (_database_key, wrapped) = create_database_key(&root_key).unwrap();
    let key_file = KeyFile {
        root_key: wrapped_root,
        database_key: wrapped,
    };
    (root_key, key_file)
}

pub(crate) const PASSWORD_OF_THE_REAL_CHAIN: &str = "store staging test password";

/// A root key and the wrapped database key it seals, from the real chain at the
/// test cost (ADR 0002 section 2.3, amendment 2026-11-10). No doubles.
fn real_keys() -> (RootKey, WrappedDatabaseKey) {
    let (root_key, key_file) = real_key_file_at(test_cost::policy());
    (root_key, key_file.database_key)
}

/// A database key of the real chain; the derivation runs once per process.
fn database_key() -> DatabaseKey {
    static KEYS: OnceLock<(RootKey, WrappedDatabaseKey)> = OnceLock::new();
    let (root_key, wrapped) = KEYS.get_or_init(real_keys);
    open_database_key(root_key, wrapped).unwrap()
}

/// The name of the staging database is the name of the database and
/// `.creating`, the file the removal and the rename of the store name too.
#[test]
fn the_staging_name_is_the_database_name_and_creating() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let mut lock = ProfileLock::acquire(&database).unwrap();

    let staging = KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .create_staging_database(&mut lock, &database_key())
        .unwrap();
    drop(staging);

    assert_eq!(files_left(&database), [".creating", ".lock"]);
}

/// The lock of another database is refused before any file operation: nothing
/// is created, in the directory of either database.
#[test]
fn creating_the_staging_database_with_the_lock_of_another_database_creates_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let two = directory.path().join("two.db");
    let mut lock_of_one = ProfileLock::acquire(&directory.path().join("one.db")).unwrap();
    let before = directory_listing(directory.path());

    let refused = KeyFiles::new(&two, &PlatformFiles)
        .unwrap()
        .create_staging_database(&mut lock_of_one, &database_key());

    assert_eq!(
        refused.err(),
        Some(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(directory_listing(directory.path()), before);
}

/// The staging database of a T1 creation is built under the lock its recorded
/// attempt holds (holder SL-HOLD-PS967 note 7/6 item 1); an attempt under the
/// lock of another database creates nothing.
#[test]
fn the_staging_database_of_an_attempt_is_built_under_the_lock_it_holds() {
    let directory = tempfile::tempdir().unwrap();
    let one = directory.path().join("one.db");
    let mut lock_of_one = ProfileLock::acquire(&one).unwrap();
    let files_of_one = KeyFiles::new(&one, &PlatformFiles).unwrap();
    let mut attempt = files_of_one
        .record_attempt(
            &mut lock_of_one,
            PreparedLocator::for_tests(KeyLocator::new(vec![1; 24])),
        )
        .unwrap();
    let before = directory_listing(directory.path());

    let refused = KeyFiles::new(&directory.path().join("two.db"), &PlatformFiles)
        .unwrap()
        .create_staging_database_for_attempt(&mut attempt, &database_key());
    assert_eq!(
        refused.err(),
        Some(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );
    assert_eq!(directory_listing(directory.path()), before);

    let staging = files_of_one
        .create_staging_database_for_attempt(&mut attempt, &database_key())
        .unwrap();
    drop(staging);
    drop(attempt);

    let mut creating = one.into_os_string();
    creating.push(".creating");
    assert!(PathBuf::from(creating).exists());
}

/// Every spelling of the database through a linked directory ends at the
/// canonical database: the staging file is in the real directory, owner-only
/// on unix, and the link holds no file of its own.
#[test]
fn the_staging_database_is_created_at_the_staging_sibling_of_the_canonical_database() {
    let directory = tempfile::tempdir().unwrap();
    let real = directory.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = directory.path().join("link");
    if !symlink("real", &link) {
        // No links on this platform: nothing to spell twice.
        return;
    }
    let spelled = link.join("profile.db");
    let mut lock = ProfileLock::acquire(&spelled).unwrap();

    let staging = KeyFiles::new(&spelled, &PlatformFiles)
        .unwrap()
        .create_staging_database(&mut lock, &database_key())
        .unwrap();
    drop(staging);

    let canonical = real.canonicalize().unwrap().join("profile.db");
    let created = sibling(&canonical, ".creating");
    assert!(created.is_file(), "{created:?}");
    assert_eq!(
        directory_listing(&real),
        ["profile.db.creating", "profile.db.lock"]
    );
    if let Ok(bits) = permission_bits(&created) {
        assert_eq!(bits & 0o077, 0, "owner-only, got {bits:o}");
    }
}

/// A staging file an earlier attempt left is never reused: the creation fails
/// with the bytes unchanged, and succeeds once `remove_staging` ran.
#[test]
fn a_stale_staging_database_is_refused_until_it_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    std::fs::write(sibling(&database, ".creating"), b"a half-written database").unwrap();

    let refused = files.create_staging_database(&mut lock, &database_key());

    assert_eq!(refused.err(), Some(StoreError::DatabaseFile));
    assert_eq!(
        std::fs::read(sibling(&database, ".creating")).unwrap(),
        b"a half-written database"
    );
    files.remove_staging(&mut lock).unwrap();
    assert!(
        files
            .create_staging_database(&mut lock, &database_key())
            .is_ok()
    );
}

/// A directory at the staging name is an error, and it stays with what it holds.
#[test]
fn a_directory_at_the_staging_name_is_an_error_and_stays() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let staging_name = sibling(&database, ".creating");
    std::fs::create_dir(&staging_name).unwrap();
    std::fs::write(staging_name.join("inside"), b"x").unwrap();

    let refused = KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .create_staging_database(&mut lock, &database_key());

    assert!(refused.is_err());
    assert!(staging_name.is_dir());
    assert_eq!(std::fs::read(staging_name.join("inside")).unwrap(), b"x");
}

/// The database created is the file `promote_staging` renames: a record put
/// into it reads back at the database path, and no `.creating` is left.
#[test]
fn the_staging_database_created_is_the_file_promote_renames() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let staging = files
        .create_staging_database(&mut lock, &database_key())
        .unwrap();
    staging.put("ps868.record", b"staged").unwrap();
    drop(staging);

    files.promote_staging(&mut lock).unwrap();

    let opened = Database::open(&database, &database_key()).unwrap();
    assert_eq!(
        opened
            .get("ps868.record")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"staged".as_slice())
    );
    assert_eq!(files_left(&database), ["", ".lock"]);
}

/// The creation touches the staging name and nothing else of the profile: the
/// key file, the locators and the database path stay as they were.
#[test]
fn creating_the_staging_database_touches_no_other_file_of_the_profile() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    create(&database, &key_file(0x10), Some(&locator(0x10))).unwrap();
    let key_file_bytes = std::fs::read(key_file_path(&database)).unwrap();
    let locator_bytes = std::fs::read(locator_path(&database, 0x10)).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();

    let staging = KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .create_staging_database(&mut lock, &database_key())
        .unwrap();
    drop(staging);

    assert_eq!(
        std::fs::read(key_file_path(&database)).unwrap(),
        key_file_bytes
    );
    assert_eq!(
        std::fs::read(locator_path(&database, 0x10)).unwrap(),
        locator_bytes
    );
    assert!(!database.exists(), "no database file at the database path");
    assert_eq!(
        files_left(&database),
        [".creating", ".locator-10", ".lock", ".rootkey"]
    );
}

// ---- PS-880 (SL-HOLD-PS880): the promotion goes through the port ----

/// The real file system, except the promotion of the staging database: it
/// fails with `kind` before anything is renamed, or, with `after_the_rename`,
/// renames through the real port first and then fails, as a failed sync of the
/// directory would.
struct FailingPromotion {
    kind: io::ErrorKind,
    after_the_rename: bool,
}

impl FileSystem for FailingPromotion {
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

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        if self.after_the_rename {
            PlatformFiles.promote_staging(promotion)?;
        }
        Err(io::Error::from(self.kind))
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// A profile of kind T2 at `database` with its key file and a staging
/// database, as an activation leaves them right before the promotion; returns
/// the bytes of the key file.
fn profile_before_the_promotion(database: &Path) -> Vec<u8> {
    create(database, &key_file(0x20), None).unwrap();
    std::fs::write(sibling(database, ".creating"), b"the built database").unwrap();
    std::fs::read(key_file_path(database)).unwrap()
}

/// The promotion of `database` through `files`, under its lock.
fn promote_through(database: &Path, files: &dyn FileSystem) -> Result<(), StoreError> {
    let mut profile_lock = ProfileLock::acquire(database).unwrap();
    KeyFiles::new(database, files)
        .unwrap()
        .promote_staging(&mut profile_lock)
}

/// Case 11 (mutant M7: the store renames past the port): the error of the port
/// is the error of the promotion, and nothing moves.
#[test]
fn a_failure_at_the_promotion_port_is_the_error_of_the_promotion_and_moves_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_before_the_promotion(&database);
    let failing = FailingPromotion {
        kind: io::ErrorKind::PermissionDenied,
        after_the_rename: false,
    };

    let result = promote_through(&database, &failing);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::PermissionDenied)));
    assert_eq!(files_left(&database), [".creating", ".lock", ".rootkey"]);
}

/// Case 14 (mutant M9): a database that appears at the rename (`CreateOnly` on
/// Windows reports `AlreadyExists`) is a database file, as one found before.
#[test]
fn a_destination_that_appears_at_the_promotion_is_a_database_file_error() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    profile_before_the_promotion(&database);
    let failing = FailingPromotion {
        kind: io::ErrorKind::AlreadyExists,
        after_the_rename: false,
    };

    let result = promote_through(&database, &failing);

    assert_eq!(result, Err(StoreError::DatabaseFile));
    assert_eq!(files_left(&database), [".creating", ".lock", ".rootkey"]);
}

/// Case 15 (escape E15): a sync that fails after the rename is an error, the
/// database is at its path, and the cleanup of an incomplete creation then
/// refuses to remove the key file that opens it.
#[test]
fn a_directory_sync_that_fails_after_the_rename_keeps_the_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let key_file_bytes = profile_before_the_promotion(&database);
    let failing = FailingPromotion {
        kind: io::ErrorKind::InvalidInput,
        after_the_rename: true,
    };

    let result = promote_through(&database, &failing);

    assert_eq!(result, Err(StoreError::Io(io::ErrorKind::InvalidInput)));
    assert_eq!(std::fs::read(&database).unwrap(), b"the built database");
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    assert_eq!(
        KeyFiles::new(&database, &PlatformFiles)
            .unwrap()
            .clear_incomplete_creation(&mut profile_lock),
        Err(StoreError::DatabaseFile)
    );
    assert_eq!(
        std::fs::read(key_file_path(&database)).unwrap(),
        key_file_bytes
    );
    assert_eq!(files_left(&database), ["", ".lock", ".rootkey"]);
}

// ---- the cost policy of the key file reader (ADR 0002 section 2.3, amendment 2026-11-10) ----

/// `KeyFiles::new` is the product reader: a key file whose root key was wrapped at
/// the test cost is refused as malformed, before any derivation (the KDF header
/// is outside the product window), and the same bytes read with the test cost.
#[test]
fn key_files_new_refuses_a_test_cost_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let (_root_key, test_cost_file) = real_key_file_at(test_cost::policy());
    create(&database, &test_cost_file, None).unwrap();

    let refused = KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .read_for_unlock();
    let read_at_the_test_cost =
        KeyFiles::with_kdf_cost(&database, &PlatformFiles, test_cost::policy())
            .unwrap()
            .read_for_unlock();

    assert_eq!(
        refused.err(),
        Some(StoreError::KeyFile(KeyFileError::KeyFileMalformed))
    );
    assert_eq!(
        read_at_the_test_cost.unwrap().0.root_key.to_bytes(),
        test_cost_file.root_key.to_bytes(),
        "the refusal is the cost, not the bytes"
    );
}
