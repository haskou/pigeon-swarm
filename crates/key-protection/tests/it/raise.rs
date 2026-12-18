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
    sync::atomic::{AtomicUsize, Ordering},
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

use crate::support::{self, KEY_FILE, PASSWORD, sibling};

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
    files: &Forwarding<KeyFileWrites>,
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
