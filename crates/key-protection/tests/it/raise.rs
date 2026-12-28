// SPDX-License-Identifier: AGPL-3.0-only
//! The raise of the Argon2id memory cost on an unlock (ADR 0002 section 2.5): the
//! raised wrap is stored under the held lock only, and a failed write does not
//! fail the unlock.
//!
//! The test cost never raises, so these tests write their profile at the
//! production cost and open it with a memory reading that leaves room for one
//! step; they run in the `argon2-heavy` group of `.config/nextest.toml`.

use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

use pigeon_crypto::{kdf::cost::KdfCost, mothers::doubles::FixedMemory};
use pigeon_key_protection::test_support::shared_lock::SharedLock;
use pigeon_key_protection::{
    error::KeyProtectionError,
    held_lock::{FileLock, HeldLock},
    open::{OpenIntent, Opened, unlock_or_create},
    test_support::{
        TestPorts,
        file_system::{FileOverrides, Forwarding},
    },
};
use pigeon_platform::{
    key_files::{KeyFileTarget, SiblingFile, TargetRole},
    memory::MemInfo,
};
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};

use crate::support::{self, KEY_FILE, PASSWORD, T1_LOCATOR, Tier, sibling};

/// Reports 2.5 GiB of RAM and plenty free: the policy of ADR 0002 section 2.5
/// allows exactly one step (256 to 320 MiB), so an unlock raises.
const ROOM_FOR_ONE_STEP: FixedMemory = FixedMemory(MemInfo {
    available: 64 << 30,
    total: 5 << 29,
});

/// The real file system that counts the writes of the key file and can fail them.
struct KeyFileWrites {
    fail: bool,
    attempts: AtomicUsize,
}

impl KeyFileWrites {
    fn counting(fail: bool) -> Forwarding<Self> {
        Forwarding(Self {
            fail,
            attempts: AtomicUsize::new(0),
        })
    }
}

impl FileOverrides for KeyFileWrites {
    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile) {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(io::Error::other("disk full"));
            }
        }
        PlatformFiles.write_atomically(target, bytes)
    }
}

/// A profile written at the production cost and closed again, and the ports that
/// raise it.
fn production_profile() -> (tempfile::TempDir, PathBuf, TestPorts) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let writing = TestPorts::default().with_kdf_cost(KdfCost::PRODUCTION);
    let mut lock = HeldLock::take(&path).unwrap();
    drop(support::create_at(&path, &mut lock, &writing, &support::seed(), PASSWORD).unwrap());
    drop(lock);
    let raising = TestPorts::default()
        .with_kdf_cost(KdfCost::PRODUCTION)
        .with_memory(Box::new(ROOM_FOR_ONE_STEP));
    (directory, path, raising)
}

fn open_over(
    path: &Path,
    files: &dyn FileSystem,
    lock: &mut dyn FileLock,
    ports: &TestPorts,
) -> Result<Opened, KeyProtectionError> {
    unlock_or_create(
        &KeyFiles::with_kdf_cost(path, files, ports.ports().kdf_cost).unwrap(),
        lock,
        path,
        PASSWORD,
        OpenIntent::OpenExisting,
        None,
        &ports.ports(),
    )
}

#[test]
fn an_unlock_that_may_raise_stores_the_raised_wrap_under_the_held_lock() {
    let (_directory, path, ports) = production_profile();
    let before = std::fs::read(sibling(&path, KEY_FILE)).unwrap();
    let files = KeyFileWrites::counting(false);
    let mut lock = HeldLock::take(&path).unwrap();

    open_over(&path, &files, &mut lock, &ports).unwrap();

    assert_eq!(files.attempts.load(Ordering::SeqCst), 1);
    assert_ne!(std::fs::read(sibling(&path, KEY_FILE)).unwrap(), before);
    let production = TestPorts::default().with_kdf_cost(KdfCost::PRODUCTION);
    open_over(&path, &files, &mut lock, &production).unwrap();
}

#[test]
fn a_handle_without_the_lock_stores_no_raised_wrap() {
    let (_directory, path, ports) = production_profile();
    let before = std::fs::read(sibling(&path, KEY_FILE)).unwrap();
    let files = KeyFileWrites::counting(false);

    open_over(&path, &files, &mut SharedLock, &ports).unwrap();

    assert_eq!(files.attempts.load(Ordering::SeqCst), 0);
    assert_eq!(std::fs::read(sibling(&path, KEY_FILE)).unwrap(), before);
}

#[test]
fn a_failed_write_of_the_raised_wrap_does_not_fail_the_unlock_and_keeps_the_old_wrap() {
    let (_directory, path, ports) = production_profile();
    let before = std::fs::read(sibling(&path, KEY_FILE)).unwrap();
    let files = KeyFileWrites::counting(true);
    let mut lock = HeldLock::take(&path).unwrap();

    let opened = open_over(&path, &files, &mut lock, &ports);

    assert!(
        opened.is_ok(),
        "the unlock failed because the raise was not stored"
    );
    assert_eq!(files.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read(sibling(&path, KEY_FILE)).unwrap(), before);
}

/// The notice of a raise comes once, after the password was accepted, while the
/// key file still holds the old wrap: the raised one is stored only after it.
#[test]
fn the_raise_notice_comes_once_and_before_the_raised_wrap_is_stored() {
    let (_directory, path, ports) = production_profile();
    let before = std::fs::read(sibling(&path, KEY_FILE)).unwrap();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let ports = ports.with_raise_starts({
        let (seen, key_file) = (Arc::clone(&seen), sibling(&path, KEY_FILE));
        Box::new(move || {
            let on_disk = std::fs::read(&key_file).unwrap();
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(on_disk);
        })
    });
    let files = KeyFileWrites::counting(false);
    let mut lock = HeldLock::take(&path).unwrap();

    open_over(&path, &files, &mut lock, &ports).unwrap();

    let seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(seen.len(), 1, "one notice for the one raise");
    assert_eq!(
        seen[0], before,
        "the notice came after the raised wrap was stored"
    );
    assert_eq!(files.attempts.load(Ordering::SeqCst), 1);
    assert_ne!(std::fs::read(sibling(&path, KEY_FILE)).unwrap(), before);
}

/// The password-and-factor unlock (T1) passes the notice on as the password-only
/// one does: once, for the one raise it stores.
#[test]
fn a_t1_unlock_that_raises_tells_of_the_raise_once() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let store = Tier::OsKeychain.store();
    let writing = TestPorts::with_store(Box::new(store.clone())).with_kdf_cost(KdfCost::PRODUCTION);
    let mut lock = HeldLock::take(&path).unwrap();
    drop(support::create_at(&path, &mut lock, &writing, &support::seed(), PASSWORD).unwrap());
    assert!(
        sibling(&path, T1_LOCATOR).exists(),
        "the profile is a T1 one"
    );
    let before = std::fs::read(sibling(&path, KEY_FILE)).unwrap();
    let notices = Arc::new(AtomicUsize::new(0));
    let ports = TestPorts::with_store(Box::new(store))
        .with_kdf_cost(KdfCost::PRODUCTION)
        .with_memory(Box::new(ROOM_FOR_ONE_STEP))
        .with_raise_starts({
            let notices = Arc::clone(&notices);
            Box::new(move || {
                notices.fetch_add(1, Ordering::SeqCst);
            })
        });

    open_over(&path, &PlatformFiles, &mut lock, &ports).unwrap();

    assert_eq!(
        notices.load(Ordering::SeqCst),
        1,
        "one notice for the one raise"
    );
    assert_ne!(
        std::fs::read(sibling(&path, KEY_FILE)).unwrap(),
        before,
        "the T1 wrap was raised"
    );
}

/// Where a raise is stopped while its wrap is stored (`SEC-21`): the platform's
/// atomic replace writes and syncs the staged `<key file>.tmp`, then renames it
/// over the key file.
#[derive(Clone, Copy)]
enum StopPoint {
    /// The staged file holds the raised wrap; the rename never ran.
    BeforeTheRename,
    /// The rename ran; the unlock never learned that the write ended.
    AfterTheRename,
}

/// The real file system that stops the write of the key file at a [`StopPoint`]
/// and keeps the bytes of the raised wrap.
struct StopsTheRaise {
    at: StopPoint,
    /// `<key file>.tmp`, the name the platform stages the new key file under.
    staged: PathBuf,
    raised: Mutex<Option<Vec<u8>>>,
}

impl FileOverrides for StopsTheRaise {
    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() != TargetRole::Sibling(SiblingFile::KeyFile) {
            return PlatformFiles.write_atomically(target, bytes);
        }
        *self.raised.lock().unwrap_or_else(PoisonError::into_inner) = Some(bytes.to_vec());
        match self.at {
            StopPoint::BeforeTheRename => std::fs::write(&self.staged, bytes)?,
            StopPoint::AfterTheRename => PlatformFiles.write_atomically(target, bytes)?,
        }
        Err(io::Error::other("the process stopped here"))
    }
}

/// A raise stopped at `at`, then an open of what is left with the same password
/// and no raise; returns the key file before, the raised wrap and the key file
/// after.
fn stopped_raise(at: StopPoint) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (_directory, path, ports) = production_profile();
    let before = std::fs::read(sibling(&path, KEY_FILE)).unwrap();
    let files = Forwarding(StopsTheRaise {
        at,
        staged: sibling(&sibling(&path, KEY_FILE), ".tmp"),
        raised: Mutex::new(None),
    });
    let mut lock = HeldLock::take(&path).unwrap();

    open_over(&path, &files, &mut lock, &ports).expect("a raise never fails the unlock");
    let after = std::fs::read(sibling(&path, KEY_FILE)).unwrap();
    let raised = files
        .raised
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();

    let production = TestPorts::default().with_kdf_cost(KdfCost::PRODUCTION);
    open_over(&path, &PlatformFiles, &mut lock, &production)
        .expect("what the stop left opens with the same password");
    (before, raised.expect("the raise reached the write"), after)
}

#[test]
fn a_raise_stopped_before_the_rename_leaves_the_old_wrap_which_opens() {
    let (before, raised, after) = stopped_raise(StopPoint::BeforeTheRename);

    assert_eq!(after, before, "the old wrap is the key file");
    assert_ne!(raised, before, "the staged file held the raised wrap");
}

#[test]
fn a_raise_stopped_after_the_rename_leaves_the_raised_wrap_which_opens() {
    let (before, raised, after) = stopped_raise(StopPoint::AfterTheRename);

    assert_eq!(after, raised, "the raised wrap is the key file");
    assert_ne!(after, before);
}
