// SPDX-License-Identifier: AGPL-3.0-only
//! The profile chain with real keys: Argon2id at its production cost,
//! AES-256-GCM wraps and a real `SQLCipher` file in a temporary directory. No
//! doubles.

use std::{
    fmt::{Debug, Write as _},
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use pigeon_crypto::{error::LocalProtectionError, prekeys::MAX_PREKEY_ID};
use pigeon_platform::{key_files::ReadError, memory::MemInfo};
use tracing::{Event, Level, Metadata, field::Field, field::Visit, span};

use super::*;

const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &str = "correct horse battery staple";

/// Serializes the 256 MiB Argon2 matrices across test processes (the same
/// lock file as `pigeon-crypto`'s tests, handbook "Toolchain").
fn exclusive_memory_lock() -> File {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock"))
        .unwrap();
    file.lock().unwrap();
    file
}

fn database_path(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("profile.db")
}

fn file_names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn public_key_of(profile: &Profile) -> Vec<u8> {
    profile
        .device()
        .auth_key()
        .public_key()
        .unwrap()
        .serialize()
        .to_vec()
}

#[test]
fn a_new_profile_is_a_database_and_its_key_file() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();

    Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();

    assert_eq!(
        file_names(directory.path()),
        ["profile.db", "profile.db.rootkey"]
    );
}

#[test]
fn reopening_gives_the_same_registration_id_and_auth_key() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    let first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let second = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();

    assert_eq!(
        first.device().registration_id(),
        second.device().registration_id()
    );
    assert_eq!(public_key_of(&first), public_key_of(&second));
}

#[test]
fn two_profiles_have_different_auth_keys() {
    let _lock = exclusive_memory_lock();
    let (first_directory, second_directory) =
        (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    let first =
        Profile::open_or_create(&database_path(&first_directory), PASSWORD.as_bytes(), SEED)
            .unwrap();
    let second =
        Profile::open_or_create(&database_path(&second_directory), PASSWORD.as_bytes(), SEED)
            .unwrap();

    assert_ne!(public_key_of(&first), public_key_of(&second));
}

#[test]
fn a_wrong_password_is_refused_and_changes_no_file() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let key_file = std::fs::read(directory.path().join("profile.db.rootkey")).unwrap();
    let database = std::fs::read(&path).unwrap();

    let error = Profile::open_or_create(&path, b"not the password", SEED)
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Protection(LocalProtectionError::WrongPasswordOrFactor)
    ));
    assert_eq!(
        std::fs::read(directory.path().join("profile.db.rootkey")).unwrap(),
        key_file
    );
    assert_eq!(std::fs::read(&path).unwrap(), database);
}

#[test]
fn an_empty_password_is_refused_before_any_file_is_written() {
    let directory = tempfile::tempdir().unwrap();

    let error = Profile::open_or_create(&database_path(&directory), b"", SEED)
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Password(PasswordError::Empty)
    ));
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn a_password_that_is_not_text_is_refused_before_any_file_is_written() {
    let directory = tempfile::tempdir().unwrap();

    let error = Profile::open_or_create(&database_path(&directory), &[0xff, 0xfe], SEED)
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::PasswordEncoding));
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn a_seed_that_is_not_canonical_is_refused_before_any_file_is_written() {
    let directory = tempfile::tempdir().unwrap();

    let error = Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), b"SHORT")
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::Seed(_)));
    assert!(!error.to_string().contains("SHORT"));
    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn a_database_file_without_a_key_file_is_refused_and_no_key_file_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    std::fs::write(&path, b"someone else's file").unwrap();

    let error = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Store(StoreError::DatabaseFile)
    ));
    assert_eq!(file_names(directory.path()), ["profile.db"]);
}

#[test]
fn neither_the_password_nor_the_seed_is_on_disk() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();

    for name in file_names(directory.path()) {
        let bytes = std::fs::read(directory.path().join(name)).unwrap();
        for secret in [PASSWORD.as_bytes(), SEED] {
            assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        }
    }
}

#[test]
fn a_missing_database_file_is_refused_and_not_silently_recreated() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    std::fs::remove_file(&path).unwrap();

    let error = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
        .err()
        .unwrap();

    assert!(matches!(
        error,
        ProfileError::Store(StoreError::DatabaseFile)
    ));
}

const OTHER_SEED: &[u8] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

#[test]
fn a_profile_refuses_the_seed_of_another_account_without_echoing_it() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let registration_id = first.device().registration_id();
    drop(first);

    let error = Profile::open_or_create(&path, PASSWORD.as_bytes(), OTHER_SEED)
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::AccountMismatch));
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains(std::str::from_utf8(OTHER_SEED).unwrap()));
    assert!(!shown.contains(std::str::from_utf8(SEED).unwrap()));
    assert!(!shown.contains(PASSWORD));
    // The refusal changed nothing: the profile still opens for its account.
    let again = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert_eq!(again.device().registration_id(), registration_id);
}

#[test]
fn a_new_profile_can_be_checked_before_the_seed_is_shown() {
    let directory = tempfile::tempdir().unwrap();

    Profile::check_new(&database_path(&directory), PASSWORD.as_bytes()).unwrap();

    assert_eq!(file_names(directory.path()), Vec::<String>::new());
}

#[test]
fn a_new_profile_is_not_checked_over_an_existing_one() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();

    let error = Profile::check_new(&path, PASSWORD.as_bytes())
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::AlreadyExists));
}

#[test]
fn a_database_file_alone_stops_the_check_of_a_new_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    std::fs::write(&path, b"someone else's file").unwrap();

    let error = Profile::check_new(&path, PASSWORD.as_bytes())
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::AlreadyExists));
}

#[test]
fn a_password_that_cannot_be_set_stops_the_check_of_a_new_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    assert!(matches!(
        Profile::check_new(&path, b"").err().unwrap(),
        ProfileError::Password(PasswordError::Empty)
    ));
    assert!(matches!(
        Profile::check_new(&path, &[0xff, 0xfe]).err().unwrap(),
        ProfileError::PasswordEncoding
    ));
}

// ---- PS-417: the order of binding and device state ---------------------------

/// The record the device state is kept in (`pigeon_store::device_state`).
const DEVICE_STATE_RECORD: &str = "device.state.v1";

#[test]
fn a_seed_of_another_account_is_refused_before_any_device_state_is_written() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    // A profile bound to SEED that holds no device state yet.
    let bound = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    bound.database.delete(DEVICE_STATE_RECORD).unwrap();
    assert!(bound.database.get(DEVICE_STATE_RECORD).unwrap().is_none());

    let error = Profile::open_or_create(&path, PASSWORD.as_bytes(), OTHER_SEED)
        .err()
        .unwrap();

    assert!(matches!(error, ProfileError::AccountMismatch));
    assert!(
        bound.database.get(DEVICE_STATE_RECORD).unwrap().is_none(),
        "the refused open drew and stored a device state"
    );
    // The right seed still opens it and draws the state then.
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert!(bound.database.get(DEVICE_STATE_RECORD).unwrap().is_some());
}

// ---- PS-417: the prekey id claims ---------------------------------------------

#[test]
fn of_two_open_handles_only_the_first_to_claim_an_id_keeps_it() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let second = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    // Both read the used set while it was empty, like two live processes.
    let first_claims = first.prekey_id_claims().unwrap();
    let second_claims = second.prekey_id_claims().unwrap();

    assert!(!first_claims.is_used(4_242));
    assert!(
        second_claims.is_used(4_242),
        "the second handle took an id the first owns"
    );
    assert!(!second_claims.is_used(4_243));
    first_claims.finish().unwrap();
    second_claims.finish().unwrap();

    let used = first.used_prekey_ids().unwrap();
    assert_eq!(used.len(), 2);
    assert!(used.contains(4_242) && used.contains(4_243));
}

#[test]
fn an_id_is_not_handed_out_twice_by_the_same_claims() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();
    let claims = profile.prekey_id_claims().unwrap();

    assert!(!claims.is_used(9));
    assert!(claims.is_used(9));
    claims.finish().unwrap();
}

#[test]
fn a_store_failure_while_claiming_is_reported_by_finish_and_stops_the_claims() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();
    let claims = profile.prekey_id_claims().unwrap();

    // Id 0 is out of range: the store refuses it, the predicate must not
    // pass it as a free id.
    assert!(claims.is_used(0));
    assert!(claims.is_used(MAX_PREKEY_ID));
    let error = claims.finish().err().unwrap();

    assert_eq!(error, StoreError::PrekeyIdOutOfRange);
    assert!(profile.used_prekey_ids().unwrap().is_empty());
}

// ---- PS-417: the raised wrap and an injected file system ------------------------

/// Reports 2.5 GiB of RAM and plenty free: the policy of ADR 0002 section 2.5
/// then allows exactly one step (256 to 320 MiB), so an unlock raises.
struct RoomForOneStep;

impl MemoryProbe for RoomForOneStep {
    fn read(&self) -> Option<MemInfo> {
        const GIB: u64 = 1024 * 1024 * 1024;
        Some(MemInfo {
            available: 64 * GIB,
            total: GIB * 5 / 2,
        })
    }
}

/// A clock that advances one millisecond per reading: a fast unlock.
struct FastClock(AtomicU64);

impl MonotonicClock for FastClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.fetch_add(1, Ordering::SeqCst))
    }
}

fn raising_environment() -> Environment {
    Environment::with_ports(
        Box::new(RoomForOneStep),
        Box::new(FastClock(AtomicU64::new(0))),
    )
}

/// The real file system that can be told to fail its writes, and counts the
/// attempts. Reads and everything else are the real ones.
struct WritesFail {
    fail: bool,
    attempts: AtomicUsize,
}

impl WritesFail {
    fn new(fail: bool) -> Self {
        Self {
            fail,
            attempts: AtomicUsize::new(0),
        }
    }
}

impl FileSystem for WritesFail {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(io::Error::other("disk full"))
        } else {
            PlatformFiles.write_atomically(path, bytes)
        }
    }

    fn create_new_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(path, bytes)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.remove(path)
    }
}

/// Collects the text of every `WARN` event of the thread it is installed on.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

struct FieldText<'a>(&'a mut String);

impl Visit for FieldText<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        write!(self.0, "{}={value:?} ", field.name()).unwrap();
    }
}

impl tracing::Subscriber for Warnings {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        if *event.metadata().level() == Level::WARN {
            let mut text = String::new();
            event.record(&mut FieldText(&mut text));
            self.0.lock().unwrap().push(text);
        }
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

/// A profile on disk, made with the real file system.
fn existing_profile(directory: &tempfile::TempDir) -> PathBuf {
    let path = database_path(directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    path
}

fn key_file_bytes(directory: &tempfile::TempDir) -> Vec<u8> {
    std::fs::read(directory.path().join("profile.db.rootkey")).unwrap()
}

fn open_with(
    path: &Path,
    files: &WritesFail,
    environment: &Environment,
) -> Result<Profile, ProfileError> {
    let seed = Seed::from_provisioning(SEED).unwrap();
    Profile::open_in(path, PASSWORD.as_bytes(), &seed, files, environment)
}

#[test]
fn an_unlock_that_may_raise_stores_the_raised_wrap() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let before = key_file_bytes(&directory);
    let files = WritesFail::new(false);

    open_with(&path, &files, &raising_environment()).unwrap();

    // This is the control of the next test: the injected environment really
    // makes the unlock raise, and the key file is the one that changes.
    assert_eq!(files.attempts.load(Ordering::SeqCst), 1);
    assert_ne!(key_file_bytes(&directory), before);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
}

#[test]
fn a_failed_write_of_the_raised_wrap_only_warns_and_the_unlock_succeeds() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let before = key_file_bytes(&directory);
    let files = WritesFail::new(true);
    let warnings = Warnings::default();

    let opened = tracing::subscriber::with_default(warnings.clone(), || {
        open_with(&path, &files, &raising_environment())
    });

    let profile = opened.expect("the unlock failed because the raised wrap was not stored");
    assert_eq!(files.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        key_file_bytes(&directory),
        before,
        "the old wrap was changed"
    );
    let warnings = warnings.0.lock().unwrap();
    assert_eq!(warnings.len(), 1, "expected one warning, got {warnings:?}");
    assert!(warnings[0].contains("could not be stored"), "{warnings:?}");
    assert!(warnings[0].contains("file system error"), "{warnings:?}");
    assert!(!warnings[0].contains(PASSWORD), "{warnings:?}");
    // The old wrap still opens, and the profile is the same one.
    let again = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert_eq!(public_key_of(&again), public_key_of(&profile));
}
