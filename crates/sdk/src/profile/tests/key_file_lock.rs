// SPDX-License-Identifier: AGPL-3.0-only
//! The writes of the key files that must not race (card PS-842, review SL-PS247
//! follow-up F2): the locators of other kinds are removed only by the handle
//! that holds the single-open lock, and never while a kind change runs.
//!
//! Real profiles, real Argon2id and real key files in a temporary directory.
//! The one structural blob is the wrap of a hardware kind (`macos-se`, `0x01`)
//! that a kind change writes: it never opens, it only names the kind, as in the
//! tests of `pigeon-store`.

use crate::test_files;
use std::{
    sync::{
        atomic::AtomicBool,
        mpsc::{Receiver, Sender, channel},
    },
    thread,
};

use pigeon_crypto::{
    kdf::RamPolicy,
    local_protection::{UnlockedKind, WrappedRootKey, unlock_password_only},
    password::Password,
};
use pigeon_platform::{
    capability::Presence,
    keystore::{
        Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput,
        KeyLocator, NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason,
        test_opening::OpenedForTests,
    },
    profile_lock::LockError,
};
use pigeon_store::key_files::{KindChanged, Locator};

use super::*;

/// The locator of another kind that a crash in the middle of a kind change
/// leaves (ADR 0008 section 2.10).
const STRAY_KIND: u8 = 0x01;

/// The locator file of `kind` (`<db>.locator-<kk>`), named here because
/// `KeyFiles::locator_path` is private to the store (SL-PS842H).
fn locator_file(path: &Path, kind: u8) -> PathBuf {
    let mut name = path.file_name().unwrap().to_os_string();
    name.push(format!(".locator-{kind:02x}"));
    path.with_file_name(name)
}

fn stray_locator(path: &Path) -> PathBuf {
    locator_file(path, STRAY_KIND)
}

fn leave_a_stray_locator(path: &Path) {
    test_files::write(stray_locator(path), b"left by a crash").unwrap();
}

/// The token of a real unlock of the key file at `path` with the production
/// Argon2id.
fn token_of_a_real_unlock(path: &Path) -> UnlockedKind {
    let _lock = exclusive_memory_lock();
    let (key_file, _) = KeyFiles::new(path, &PlatformFiles)
        .unwrap()
        .read_for_unlock()
        .unwrap();
    let password = Password::for_unlock(PASSWORD).unwrap();
    #[expect(
        clippy::disallowed_methods,
        reason = "the token of a real unlock for the store test, outside the profile flow (card PS-959, SL-HOLD-PS959-r3 H13 test site)"
    )]
    let unlocked = quiet_environment()
        .with(|environment| {
            unlock_password_only(
                &key_file.root_key,
                &password,
                RamPolicy::Checked,
                environment,
            )
        })
        .unwrap();
    unlocked.kind()
}

/// A structurally valid wrap of the hardware kind `macos-se` (the layout of
/// PS-021) and the locator that kind needs.
pub(super) fn hardware_wrap_and_locator() -> (WrappedRootKey, Locator) {
    let mut bytes = vec![1, STRAY_KIND, 0x01, 0, 1, 0x13];
    bytes.extend_from_slice(&262_144_u32.to_le_bytes());
    bytes.extend_from_slice(&3_u32.to_le_bytes());
    bytes.extend_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(&[0x01; 16]);
    bytes.extend_from_slice(&[0xaa; 12 + 48]);
    (
        WrappedRootKey::from_bytes(&bytes).unwrap(),
        Locator::new(STRAY_KIND, vec![0x01; 284]).unwrap(),
    )
}

#[test]
fn a_locator_of_another_kind_goes_when_the_lock_holder_opens_the_profile() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_locator(&path);

    let profile = Profile::open(&path, PASSWORD.as_bytes());

    assert!(profile.is_ok());
    assert!(!stray_locator(&path).exists());
}

#[test]
fn a_second_open_is_refused_and_removes_no_locator_while_the_first_holds_the_lock() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let first = Profile::open(&path, PASSWORD.as_bytes()).unwrap();
    leave_a_stray_locator(&path);

    let second = Profile::open(&path, PASSWORD.as_bytes());

    assert!(matches!(second, Err(ProfileError::AlreadyOpen)));
    assert!(stray_locator(&path).exists());
    drop(first);
    assert!(Profile::open(&path, PASSWORD.as_bytes()).is_ok());
    assert!(!stray_locator(&path).exists());
}

#[test]
fn a_handle_without_the_lock_removes_no_locator() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let _first = Profile::open(&path, PASSWORD.as_bytes()).unwrap();
    leave_a_stray_locator(&path);

    let sharing = Profile::sharing_the_file(|| Profile::open(&path, PASSWORD.as_bytes()));

    assert!(sharing.is_ok());
    assert!(stray_locator(&path).exists());
}

/// Card PS-867 (review SL-PS867 item 1): with no live first handle, a lock of
/// its own would be free, so an arm that took one would remove the locator.
#[test]
fn a_handle_without_the_lock_removes_no_locator_when_no_handle_holds_it() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_locator(&path);

    let sharing = Profile::sharing_the_file(|| Profile::open(&path, PASSWORD.as_bytes()));

    assert!(sharing.is_ok());
    assert!(stray_locator(&path).exists());
}

/// Card PS-867: a handle without the lock stores no raised wrap, on a profile
/// that the injected environment would raise. No first handle is alive, so an
/// arm that took a lock of its own would get one and store the raise; the
/// control that this environment raises is
/// `an_unlock_that_may_raise_stores_the_raised_wrap`.
#[test]
fn a_handle_without_the_lock_stores_no_raised_wrap() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let before = key_file_bytes(&directory);
    let files = WritesFail::new(false);

    let opened = Profile::sharing_the_file(|| open_with(&path, &files, &raising_environment()));

    assert!(opened.is_ok());
    assert_eq!(files.attempts.load(Ordering::SeqCst), 0);
    assert_eq!(key_file_bytes(&directory), before);
}

/// Card PS-867: a handle without the lock creates nothing, before any
/// derivation: no key file, no database and no lock sidecar appear.
#[test]
fn a_handle_without_the_lock_creates_no_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    let refused =
        Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED));

    assert!(matches!(refused, Err(ProfileError::AlreadyOpen)));
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn a_wrong_password_removes_no_locator() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_locator(&path);

    let refused = Profile::open(&path, b"another password");

    assert!(refused.is_err());
    assert!(stray_locator(&path).exists());
}

#[test]
fn a_seed_of_another_account_removes_no_locator() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_locator(&path);

    let refused = Profile::open_or_create(&path, PASSWORD.as_bytes(), OTHER_SEED);

    assert!(matches!(refused, Err(ProfileError::AccountMismatch)));
    assert!(stray_locator(&path).exists());
}

/// The real file system whose `remove` fails.
struct RemovalFails;

impl FileSystem for RemovalFails {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, _target: KeyFileTarget<'_>) -> io::Result<()> {
        Err(io::Error::other("read-only file system"))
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

#[test]
fn a_failed_removal_does_not_fail_the_open_and_the_warning_names_no_secret() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_locator(&path);
    let seed = Seed::from_provisioning(SEED).unwrap();

    let warnings = Warnings::default();
    let opened = tracing::subscriber::with_default(warnings.clone(), || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &RemovalFails,
            &quiet_environment(),
        )
    });

    assert!(opened.is_ok());
    assert!(stray_locator(&path).exists());
    let warnings = warnings.0.lock().unwrap();
    assert_eq!(warnings.len(), 1, "expected one warning, got {warnings:?}");
    assert!(warnings[0].contains("could not be removed"), "{warnings:?}");
    assert!(!warnings[0].contains(PASSWORD), "{warnings:?}");
    assert!(!warnings[0].contains('/'), "no path: {warnings:?}");
}

/// The step of a key-file rewrite at which [`Pauses`] stops.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PauseAt {
    /// Before the key file is rewritten: step 2 of a kind change, after the new
    /// locator of step 1.
    KeyFileWrite,
    /// Before the first locator is removed by `remove_other_locators`.
    Removal,
}

/// The real file system that stops in the middle of a rewrite: at `at` it
/// reports that it is there, and waits to be told to go on.
struct Pauses {
    at: PauseAt,
    /// Set at the first pause: a rewrite makes several calls of one step.
    paused: AtomicBool,
    reached: Sender<()>,
    resume: Receiver<()>,
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl Pauses {
    fn pause_if(&self, at: PauseAt) {
        if self.at == at && !self.paused.swap(true, Ordering::SeqCst) {
            self.log.lock().unwrap().push("call: paused");
            self.reached.send(()).unwrap();
            self.resume.recv().unwrap();
        }
    }
}

impl FileSystem for Pauses {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile) {
            self.pause_if(PauseAt::KeyFileWrite);
        }
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.pause_if(PauseAt::Removal);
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

/// While one handle is between the steps of a kind change, no other handle can
/// take the lock the removal needs: the second is refused, not interleaved.
/// Afterwards the token taken before the change names nothing, so the removal
/// of the second handle deletes nothing (PS-841, PS-849).
#[test]
fn a_removal_of_locators_never_runs_between_the_steps_of_a_kind_change() {
    let directory = tempfile::tempdir().unwrap();
    let path = {
        let _lock = exclusive_memory_lock();
        existing_profile(&directory)
    };
    let stale_token = token_of_a_real_unlock(&path);
    let (wrap, locator) = hardware_wrap_and_locator();
    let log = Arc::new(Mutex::new(Vec::new()));
    let (reached_sender, reached) = channel();
    let (resume_sender, resume) = channel();

    let changer = thread::spawn({
        let (path, log) = (path.clone(), Arc::clone(&log));
        move || {
            let files = Pauses {
                at: PauseAt::KeyFileWrite,
                paused: AtomicBool::new(false),
                reached: reached_sender,
                resume,
                log: Arc::clone(&log),
            };
            let key_files = KeyFiles::new(&path, &files).unwrap();
            let mut lock = ProfileLock::acquire(&path).unwrap();
            let source = CountingSource::default();
            #[expect(
                clippy::disallowed_methods,
                reason = "the kind change under test, a store call with no product site in the sdk (card PS-959 crit 9: this cfg(test) call stays)"
            )]
            let result = key_files.change_kind(&mut lock, &wrap, Some(&locator), &source);
            log.lock().unwrap().push("kind change: done");
            (result, source.calls())
        }
    });
    reached.recv().unwrap();
    let other = ProfileLock::acquire(&path);
    log.lock().unwrap().push("second handle: lock refused");
    assert!(matches!(other, Err(LockError::AlreadyHeld)));
    resume_sender.send(()).unwrap();
    let (outcome, source_calls) = changer.join().unwrap();
    assert_eq!(outcome, Ok(KindChanged::Complete));
    assert_eq!(
        source_calls, 0,
        "a change away from T2 asks the T1 source nothing"
    );

    assert_eq!(
        *log.lock().unwrap(),
        [
            "call: paused",
            "second handle: lock refused",
            "kind change: done"
        ]
    );
    // A locator of a third kind, left by some other crash: the removal that the
    // stale token asks for would delete it, so it must survive the refusal.
    let third_kind_locator = locator_file(&path, 0x02);
    test_files::write(&third_kind_locator, b"left by a crash").unwrap();
    let key_files = KeyFiles::new(&path, &PlatformFiles).unwrap();
    let mut lock = ProfileLock::acquire(&path).unwrap();
    let removal = key_files.remove_other_locators(&mut lock, stale_token);
    assert_eq!(removal, Err(StoreError::UnlockTokenMismatch));
    assert!(third_kind_locator.exists(), "the refused removal kept it");
    assert!(stray_locator(&path).exists());
    assert_eq!(
        key_files.read_for_unlock().unwrap().0.factor_kind(),
        STRAY_KIND
    );
}

/// The other half of the serialization: while `remove_other_locators` runs, the
/// lock it was given is held, so no other handle can start a kind change.
#[test]
fn a_second_acquire_is_refused_while_the_removal_of_locators_runs() {
    let directory = tempfile::tempdir().unwrap();
    let path = {
        let _lock = exclusive_memory_lock();
        existing_profile(&directory)
    };
    let token = token_of_a_real_unlock(&path);
    leave_a_stray_locator(&path);
    let log = Arc::new(Mutex::new(Vec::new()));
    let (reached_sender, reached) = channel();
    let (resume_sender, resume) = channel();

    let remover = thread::spawn({
        let (path, log) = (path.clone(), Arc::clone(&log));
        move || {
            let files = Pauses {
                at: PauseAt::Removal,
                paused: AtomicBool::new(false),
                reached: reached_sender,
                resume,
                log: Arc::clone(&log),
            };
            let key_files = KeyFiles::new(&path, &files).unwrap();
            let mut lock = ProfileLock::acquire(&path).unwrap();
            let result = key_files.remove_other_locators(&mut lock, token);
            log.lock().unwrap().push("removal: done");
            result
        }
    });
    reached.recv().unwrap();
    let other = ProfileLock::acquire(&path);
    log.lock().unwrap().push("second handle: lock refused");
    assert!(matches!(other, Err(LockError::AlreadyHeld)));
    resume_sender.send(()).unwrap();
    remover.join().unwrap().unwrap();

    assert_eq!(
        *log.lock().unwrap(),
        [
            "call: paused",
            "second handle: lock refused",
            "removal: done"
        ]
    );
    assert!(!stray_locator(&path).exists());
    assert!(ProfileLock::acquire(&path).is_ok());
}

/// A counting `os-keychain` source for the kind changes of these tests (card
/// PS-843): it stands in for the credential store, never the real bus, and
/// counts every call; a change between kinds other than T1 must make none.
#[derive(Default)]
struct CountingSource {
    calls: AtomicUsize,
}

impl CountingSource {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn call(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl OpenedForTests for CountingSource {}

impl FactorSource for CountingSource {
    fn kind(&self) -> FactorKind {
        self.call();
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        self.call();
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        self.call();
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        self.call();
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        self.call();
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.call();
        Ok(Removal::Deleted)
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        self.call();
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }
}

// ---- PS-843 (holder SL-HOLD-PS843-r2 4/6, S1 to S3): a stray T1 locator ----

/// The name a stray T1 locator of these tests holds: printable text, so a
/// warning that showed it would be caught as text.
const STRAY_T1_NAME: &[u8] = b"pigeon-swarm-t1:0123456789abcdef0123456789abcdef";

/// `<db>.t1-attempts`.
fn attempt_list_file(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap().to_os_string();
    name.push(".t1-attempts");
    path.with_file_name(name)
}

/// Leaves a canonical locator of kind `0x10` naming [`STRAY_T1_NAME`].
fn leave_a_stray_t1_locator(path: &Path) {
    let mut bytes = vec![1, 0x10];
    bytes.extend_from_slice(STRAY_T1_NAME);
    test_files::write(locator_file(path, 0x10), bytes).unwrap();
}

/// The bytes of the stray T1 locator and of the list, `None` where none is.
fn stray_t1_state(path: &Path) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (
        std::fs::read(locator_file(path, 0x10)).ok(),
        std::fs::read(attempt_list_file(path)).ok(),
    )
}

/// S1: an open refused for a wrong password touches neither the stray T1 locator
/// nor the list.
#[test]
fn a_refused_open_leaves_a_stray_t1_locator_untouched() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_t1_locator(&path);
    let before = stray_t1_state(&path);

    let refused = Profile::open(&path, b"another password");

    assert!(refused.is_err());
    assert_eq!(stray_t1_state(&path), before);
    assert!(before.1.is_none(), "no list was there and none is");
}

/// S2: a handle without the lock lists nothing and keeps the stray T1 locator.
#[test]
fn a_handle_without_a_lock_lists_nothing() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let _first = Profile::open(&path, PASSWORD.as_bytes()).unwrap();
    leave_a_stray_t1_locator(&path);
    let before = stray_t1_state(&path);

    let sharing = Profile::sharing_the_file(|| Profile::open(&path, PASSWORD.as_bytes()));

    assert!(sharing.is_ok());
    assert_eq!(stray_t1_state(&path), before);
}

/// S3: a stray T1 locator whose name cannot be listed (a full list) does not
/// fail the open; the two warnings (the stray, then the clean-up of the open over
/// the same list) show neither the name, as text or hex, nor a path, nor the
/// password; the locator and the list stay.
#[test]
fn a_stray_that_cannot_be_listed_does_not_fail_the_open_and_the_warning_names_no_bytes() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_t1_locator(&path);
    let mut full = vec![1, 8];
    for byte in 1..=8_u8 {
        full.extend_from_slice(&[1, 0, 4]);
        full.extend_from_slice(&[byte; 4]);
    }
    test_files::write(attempt_list_file(&path), &full).unwrap();
    let before = stray_t1_state(&path);
    let seed = Seed::from_provisioning(SEED).unwrap();

    let warnings = Warnings::default();
    let opened = tracing::subscriber::with_default(warnings.clone(), || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &PlatformFiles,
            &quiet_environment(),
        )
    });

    assert!(opened.is_ok());
    assert_eq!(stray_t1_state(&path), before);
    let warnings = warnings.0.lock().unwrap();
    // Two warnings, in this order: the stray locator that could not be listed,
    // then the clean-up of the open, which finds the same full list and keeps all
    // eight entries (holder SL-HOLD-PS959-r3 3/8 P1: it runs after every unlock).
    assert_eq!(warnings.len(), 2, "expected two warnings, got {warnings:?}");
    assert!(
        warnings[0].contains("could not be removed") && warnings[0].contains("is full"),
        "{:?}",
        warnings[0]
    );
    assert!(
        warnings[1].contains("retired=0")
            && warnings[1].contains("dropped_live=0")
            && warnings[1].contains("kept=8"),
        "the clean-up warning carries the counts: {:?}",
        warnings[1]
    );
    let name_text = String::from_utf8_lossy(STRAY_T1_NAME);
    for warning in warnings.iter() {
        assert!(!warning.contains(&*name_text), "{warning}");
        assert!(!warning.contains("0123456789abcdef"), "{warning}");
        // The hex of `pigeon-s`, the first bytes of the name.
        assert!(!warning.contains("706967656f6e2d73"), "{warning}");
        assert!(!warning.contains(PASSWORD), "{warning}");
        assert!(!warning.contains('/'), "no path: {warning}");
    }
}
