// SPDX-License-Identifier: AGPL-3.0-only
//! The profile chain with real keys: Argon2id at its production cost,
//! AES-256-GCM wraps and a real `SQLCipher` file in a temporary directory. The
//! keys and the database are always real; only the file system is doubled, and
//! only in the tests that need one operation to fail.

use crate::test_files;
use std::{
    fmt::Debug,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_crypto::log_forms::Watched;
use pigeon_crypto::{
    error::{LocalProtectionError, PasswordError},
    prekeys::MAX_PREKEY_ID,
};
use pigeon_platform::{
    key_files::{
        KeyFileTarget, ReadError, SiblingFile, StagingPromotion, TargetRole, permission_bits,
        widen_permission_bits,
    },
    memory::{MemInfo, MemoryProbe},
    monotonic::ManualMonotonicClock,
    profile_lock::ProfileLock,
};

mod authorization;
mod canonical_names;
mod change_password;
mod creation_kill;
mod device_id;
mod exists;
mod incomplete_creation;
mod key_file_lock;
mod key_protection;
pub(in crate::profile) mod log_capture;
mod raise;
mod removal;
mod root_key_hedge;
mod single_open;
mod stored_seed;

use log_capture::Capture;

use super::test_environment::UnknownMemory;
use super::*;
use pigeon_store::error::PrekeyError;

const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &str = "correct horse battery staple";

fn database_path(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("profile.db")
}

/// The names in `directory`, without the lock sidecar `<db>.lock` that every
/// open of a profile leaves (card PS-730; it holds no data and is never
/// deleted). The lock tests check the sidecar on their own.
fn file_names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.rsplit('.').next() != Some("lock"))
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
    let directory = tempfile::tempdir().unwrap();

    Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();

    assert_eq!(
        file_names(directory.path()),
        ["profile.db", "profile.db.rootkey"]
    );
}

/// The public getter that front ends use is the public half of the device
/// signing key, and another profile has another one. Kills: a getter that
/// returns another key, or the same key for every profile.
#[test]
fn the_public_key_of_a_profile_is_the_public_half_of_its_device_key() {
    let directory = tempfile::tempdir().unwrap();
    let other_directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();
    let other =
        Profile::open_or_create(&database_path(&other_directory), PASSWORD.as_bytes(), SEED)
            .unwrap();

    let key = profile.device_public_key().unwrap();

    assert_eq!(key, profile.device().auth_key().public_key().unwrap());
    assert_ne!(key, other.device_public_key().unwrap());
}

#[test]
fn reopening_gives_the_same_registration_id_and_auth_key() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    let first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let (first_registration_id, first_key) =
        (first.device().registration_id(), public_key_of(&first));
    drop(first);
    let second = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();

    assert_eq!(first_registration_id, second.device().registration_id());
    assert_eq!(first_key, public_key_of(&second));
}

#[test]
fn two_profiles_have_different_auth_keys() {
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
    test_files::write(&path, b"someone else's file").unwrap();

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
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    test_files::remove_file(&path).unwrap();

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
    test_files::write(&path, b"someone else's file").unwrap();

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
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    // A profile bound to SEED that holds no device state yet.
    let bound = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    bound.database.delete(DEVICE_STATE_RECORD).unwrap();
    assert!(bound.database.get(DEVICE_STATE_RECORD).unwrap().is_none());

    // `bound` stays open to read the database after the refused open, so the
    // second handle is played as another process (the lock is skipped).
    let error = Profile::sharing_the_file(|| {
        Profile::open_or_create(&path, PASSWORD.as_bytes(), OTHER_SEED)
    })
    .err()
    .unwrap();

    assert!(matches!(error, ProfileError::AccountMismatch));
    assert!(
        bound.database.get(DEVICE_STATE_RECORD).unwrap().is_none(),
        "the refused open drew and stored a device state"
    );
    // The right seed still opens it and draws the state then.
    Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED))
        .unwrap();
    assert!(bound.database.get(DEVICE_STATE_RECORD).unwrap().is_some());
}

// ---- PS-417: the prekey id claims ---------------------------------------------

#[test]
fn of_two_open_handles_only_the_first_to_claim_an_id_keeps_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let first = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    let second =
        Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED))
            .unwrap();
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
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();
    let claims = profile.prekey_id_claims().unwrap();

    // Id 0 is out of range: the store refuses it, the predicate must not
    // pass it as a free id.
    assert!(claims.is_used(0));
    assert!(claims.is_used(MAX_PREKEY_ID));
    let error = claims.finish().err().unwrap();

    assert_eq!(error, StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange));
    assert!(profile.used_prekey_ids().unwrap().is_empty());
}

// ---- PS-417: the raised wrap and an injected file system ------------------------

/// A clock that advances one millisecond per reading: a fast unlock.
fn fast_clock() -> ManualMonotonicClock {
    ManualMonotonicClock::stepping(Duration::from_millis(1))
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

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(io::Error::other("disk full"))
        } else {
            PlatformFiles.write_atomically(target, bytes)
        }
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

/// The secrets of the profile of these tests: the password and the seed. A
/// capture must print neither in any form (`log_forms`, PS-1421).
fn profile_secrets() -> [Watched; 2] {
    [
        Watched::text("password", PASSWORD),
        Watched::text("seed", std::str::from_utf8(SEED).unwrap()),
    ]
}

/// The name of a key store item in every form, whole and cut to its first four
/// bytes: a warning that names the item at all is refused (ADR 0008 section 2.10).
fn item_name_watch(name: &[u8]) -> [Watched; 2] {
    [
        Watched::bytes("item name", name),
        Watched::bytes("item name, first four bytes", &name[..4]),
    ]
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
    files: &dyn FileSystem,
    environment: &Environment,
) -> Result<Profile, ProfileError> {
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();
    Profile::open_in(path, PASSWORD.as_bytes(), &seed, files, environment)
}

/// The unit tests of this crate write their profiles at the test cost (ADR 0002
/// section 2.3, amendment 2026-11-10): `m` = 16 MiB, `t` = 1, `p` = 4 in the KDF
/// header of the key file, `kdf_cost_of_this_build` of the test build.
#[test]
fn sdk_unit_test_profiles_are_written_at_the_test_cost() {
    // The key file version (1), the wrap preamble (4) and `alg`, `version` (2)
    // come first; then `m`, `t` and `p`, four bytes each, little endian.
    const MEMORY_OFFSET: usize = 7;
    let directory = tempfile::tempdir().unwrap();
    existing_profile(&directory);
    let key_file = key_file_bytes(&directory);
    let field = |index: usize| {
        let start = MEMORY_OFFSET + 4 * index;
        u32::from_le_bytes(key_file[start..start + 4].try_into().unwrap())
    };

    assert_eq!(
        (field(0), field(1), field(2)),
        (16_384, 1, 4),
        "m, t and p of the KDF header"
    );
}

// ---- PS-248: the mode of the key files and of the database ----------------------

fn quiet_environment() -> Environment {
    Environment::with_ports(Box::new(UnknownMemory), Box::new(fast_clock()))
}

/// ADR 0008 section 2.10: a wider mode found at read is not refused; it is
/// reported once, and set back to 0600 only after a successful unlock.
#[test]
fn a_widened_key_file_is_reported_once_and_tightened_after_a_successful_unlock() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = directory.path().join("profile.db.rootkey");
    if !widen_permission_bits(&key_file).unwrap() {
        // No permission bits to widen here: the profile ACL protects the file.
        return;
    }

    let capture = Capture::install();
    open_with(&path, &WritesFail::new(false), &quiet_environment()).unwrap();

    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o600,
        "not tightened after the unlock"
    );
    let warnings = capture.warnings();
    assert_eq!(warnings.len(), 1, "expected one report, got {warnings:?}");

    // The file is owner-only now: the next read has nothing to report.
    capture.clear();
    open_with(&path, &WritesFail::new(false), &quiet_environment()).unwrap();
    let reported = capture.warnings();
    assert!(reported.is_empty(), "reported again: {reported:?}");
}

/// ADR 0008 section 2.10: only a successful unlock tightens the mode; a wrong
/// password changes no file.
#[test]
fn a_failed_unlock_leaves_a_widened_key_file_widened() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = directory.path().join("profile.db.rootkey");
    if !widen_permission_bits(&key_file).unwrap() {
        return;
    }
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();

    let refused = Profile::open_in(
        &path,
        b"wrong password",
        &seed,
        &WritesFail::new(false),
        &quiet_environment(),
    );

    assert!(matches!(refused, Err(ProfileError::Protection(_))));
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o644,
        "a failure changed the mode"
    );
    // The wide file still opens: the mode is not a lock.
    open_with(&path, &WritesFail::new(false), &quiet_environment()).unwrap();
    assert_eq!(permission_bits(&key_file).unwrap(), 0o600);
}

/// Criterion 2 (defence in depth, QA PS-021): the database file is created
/// owner-only, like the key files next to it.
#[test]
fn a_new_profile_database_is_created_with_mode_0600() {
    let directory = tempfile::tempdir().unwrap();

    Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();

    assert_eq!(permission_bits(&database_path(&directory)).unwrap(), 0o600);
}

/// The real file system with one mode operation made to fail: the stat
/// (`unreadable`, like a key file removed between the read and the check) or
/// the mode change (`untightenable`, like a file whose mode cannot be set).
struct ModeFaults {
    unreadable: bool,
    untightenable: bool,
    tighten_attempts: AtomicUsize,
}

impl ModeFaults {
    fn with_unreadable_mode() -> Self {
        Self {
            unreadable: true,
            untightenable: false,
            tighten_attempts: AtomicUsize::new(0),
        }
    }

    fn with_untightenable_mode() -> Self {
        Self {
            unreadable: false,
            untightenable: true,
            tighten_attempts: AtomicUsize::new(0),
        }
    }
}

impl FileSystem for ModeFaults {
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
        if self.unreadable {
            return Err(io::Error::other("the key file is gone"));
        }
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.tighten_attempts.fetch_add(1, Ordering::SeqCst);
        if self.untightenable {
            return Err(io::Error::other("the mode cannot be changed"));
        }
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

/// Review PS-248 finding 1 (ADR 0008 section 2.10): a mode that cannot be read
/// is reported, not refused; the unlock goes on and no secret is in the report.
#[test]
fn a_key_file_mode_that_cannot_be_read_is_reported_and_the_unlock_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = directory.path().join("profile.db.rootkey");
    let files = ModeFaults::with_unreadable_mode();
    let capture = Capture::install();

    let opened = open_with(&path, &files, &quiet_environment());

    let profile = opened.expect("an unreadable key file mode failed the unlock");
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o600,
        "a mode that was never seen as wide was changed"
    );
    let warnings = capture.warnings();
    assert_eq!(warnings.len(), 1, "expected one report, got {warnings:?}");
    assert!(warnings[0].contains("profile.db.rootkey"), "{warnings:?}");
    assert!(warnings[0].contains("could not be read"), "{warnings:?}");
    capture.assert_prints_none_of(&profile_secrets());
    // The same profile: the skipped check changed nothing.
    let expected = public_key_of(&profile);
    drop(profile);
    let again = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert_eq!(public_key_of(&again), expected);
}

/// Review PS-248 finding 2 (ADR 0008 section 2.10): a widened mode whose
/// tightening fails does not fail the unlock either; it is reported once (the
/// widened mode itself is the other, separate report) and the file stays wide
/// for the next start.
#[test]
fn a_mode_that_cannot_be_set_back_is_reported_once_and_the_unlock_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = directory.path().join("profile.db.rootkey");
    if !widen_permission_bits(&key_file).unwrap() {
        // No permission bits to widen here: the profile ACL protects the file.
        return;
    }
    let files = ModeFaults::with_untightenable_mode();
    let capture = Capture::install();

    let opened = open_with(&path, &files, &quiet_environment());

    let profile = opened.expect("a mode that could not be set back failed the unlock");
    assert_eq!(files.tighten_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o644,
        "the refused mode change happened anyway"
    );
    let warnings = capture.warnings();
    let failures = warnings
        .iter()
        .filter(|warning| warning.contains("could not be set back"))
        .count();
    assert_eq!(failures, 1, "expected one failure report, got {warnings:?}");
    assert_eq!(
        warnings.len(),
        2,
        "expected one report and one failure, got {warnings:?}"
    );
    capture.assert_prints_none_of(&profile_secrets());
    // The wide file still opens: the mode is not a lock.
    let expected = public_key_of(&profile);
    drop(profile);
    let again = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert_eq!(public_key_of(&again), expected);
    assert_eq!(permission_bits(&key_file).unwrap(), 0o600);
}
