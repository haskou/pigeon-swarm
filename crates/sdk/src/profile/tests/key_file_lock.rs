// SPDX-License-Identifier: AGPL-3.0-only
//! The writes of the key files that must not race (card PS-842, review SL-PS247
//! follow-up F2): the locators of other kinds are removed only by the handle
//! that holds the single-open lock, and never while a kind change runs.
//!
//! Real profiles, real Argon2id and real key files in a temporary directory.
//! The one structural blob is the wrap of a hardware kind (`macos-se`, `0x01`)
//! that a kind change writes: it never opens, it only names the kind, as in the
//! tests of `pigeon-store`.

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
};
use pigeon_platform::profile_lock::LockError;
use pigeon_store::key_files::Locator;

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
    std::fs::write(stray_locator(path), b"left by a crash").unwrap();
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
fn hardware_wrap_and_locator() -> (WrappedRootKey, Locator) {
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
            let result = key_files.change_kind(&mut lock, &wrap, Some(&locator));
            log.lock().unwrap().push("kind change: done");
            result
        }
    });
    reached.recv().unwrap();
    let other = ProfileLock::acquire(&path);
    log.lock().unwrap().push("second handle: lock refused");
    assert!(matches!(other, Err(LockError::AlreadyHeld)));
    resume_sender.send(()).unwrap();
    changer.join().unwrap().unwrap();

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
    std::fs::write(&third_kind_locator, b"left by a crash").unwrap();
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
