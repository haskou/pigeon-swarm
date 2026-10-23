// SPDX-License-Identifier: AGPL-3.0-only
//! The key files next to the database (ADR 0008 section 2.10): names, formats,
//! the reader's refusals, owner-only mode, and the kind-change write order
//! with a crash between every step.
//!
//! These tests are about files and their order, not about keys: the wrapped
//! root keys below are structurally valid wraps (the exact layout
//! `pigeon-crypto` reads) whose sealed part is never opened, so no derivation
//! is needed. The unlock path with real Argon2id and AES-GCM is in
//! `tests/database.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;
use std::io;
use std::path::Path;

use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_platform::key_files::{ReadError, is_owner_only};
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{FileSystem, KeyFile, KeyFiles, Locator, PlatformFiles};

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

#[test]
fn the_files_are_named_after_the_database_and_the_kind() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    assert_eq!(
        files.key_file_path(),
        directory.path().join("profile.db.rootkey")
    );
    assert_eq!(
        files.locator_path(0x01),
        directory.path().join("profile.db.locator-01")
    );
    assert_eq!(
        files.locator_path(0x10),
        directory.path().join("profile.db.locator-10")
    );
}

#[test]
fn a_profile_reads_back_with_the_locator_of_its_kind_and_files_are_owner_only() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    files.create(&key_file(0x01), Some(&locator(0x01))).unwrap();
    let (read, found) = files.read_for_unlock().unwrap();
    assert!(read == key_file(0x01));
    assert_eq!(found, Some(locator(0x01)));
    assert!(is_owner_only(&files.key_file_path()).unwrap());
    assert!(is_owner_only(&files.locator_path(0x01)).unwrap());
    assert_eq!(
        files.create(&key_file(0x01), Some(&locator(0x01))),
        Err(StoreError::AlreadyExists)
    );
}

#[test]
fn a_password_only_profile_has_no_locator() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    assert_eq!(
        files.create(&key_file(0x20), Some(&locator(0x10))),
        Err(StoreError::KindMismatch)
    );
    files.create(&key_file(0x20), None).unwrap();
    let (_, found) = files.read_for_unlock().unwrap();
    assert_eq!(found, None);
    assert_eq!(files.read_for_unlock().map(|_| ()), Ok(()));
}

#[test]
fn no_key_file_is_no_profile() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    assert_eq!(files.read_for_unlock().err(), Some(StoreError::NoProfile));
}

/// ADR 0008 section 2.10: a missing, oversized, truncated, unknown-version or
/// wrong-kind locator is key loss, and the reader deletes nothing.
#[test]
fn an_unusable_locator_is_key_loss_and_nothing_is_deleted() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    files.create(&key_file(0x10), Some(&locator(0x10))).unwrap();
    let path = files.locator_path(0x10);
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
            Some(StoreError::LocatorUnusable),
            "{:?}",
            &content[..content.len().min(3)]
        );
        assert!(
            path.exists() && files.key_file_path().exists(),
            "nothing deleted"
        );
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        files.read_for_unlock().err(),
        Some(StoreError::LocatorUnusable)
    );
    // A locator of another kind does not stand in for the missing one.
    std::fs::write(files.locator_path(0x01), [1, 0x01, 7]).unwrap();
    assert_eq!(
        files.read_for_unlock().err(),
        Some(StoreError::LocatorUnusable)
    );
}

#[test]
fn a_malformed_key_file_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    for content in [Vec::new(), vec![2; 156], vec![1; 10], vec![1; 157]] {
        std::fs::write(files.key_file_path(), &content).unwrap();
        assert_eq!(
            files.read_for_unlock().err(),
            Some(StoreError::KeyFileMalformed)
        );
    }
}

#[test]
fn a_locator_payload_is_capped_and_only_t0_and_t1_have_one() {
    assert!(Locator::new(0x01, vec![0; 4094]).is_ok());
    assert_eq!(
        Locator::new(0x01, vec![0; 4095]),
        Err(StoreError::LocatorUnusable)
    );
    for kind in [0x00, 0x05, 0x20, 0xff] {
        assert_eq!(
            Locator::new(kind, vec![1]),
            Err(StoreError::LocatorUnusable)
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

    fn write_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.step()?;
        PlatformFiles.write_atomically(path, bytes)
    }

    fn create_new_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.step()?;
        PlatformFiles.create_new_atomically(path, bytes)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.step()?;
        PlatformFiles.remove(path)
    }
}

/// ADR 0008 section 2.10 "Changing the kind": a crash before step 1, between
/// 1 and 2, and between 2 and 3 always leaves a key file whose kind has its
/// locator; the stray locator goes only after an unlock under the file's kind.
#[test]
fn a_crash_between_any_two_steps_of_a_kind_change_leaves_an_openable_pair() {
    // T1 (0x10) to T0 (0x01): (0) write locator-01, (1) write rootkey, (2) remove locator-10.
    for (crash_at, expected_kind) in [(0, 0x10), (1, 0x10), (2, 0x01), (usize::MAX, 0x01)] {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        KeyFiles::new(&database, &PlatformFiles)
            .unwrap()
            .create(&key_file(0x10), Some(&locator(0x10)))
            .unwrap();

        let crashing = CrashingFiles {
            crash_at,
            operations: Cell::new(0),
        };
        let result = KeyFiles::new(&database, &crashing)
            .unwrap()
            .change_kind(&wrap_of_kind(0x01), Some(&locator(0x01)));
        assert_eq!(
            result.is_err(),
            crash_at != usize::MAX,
            "crash at {crash_at}"
        );

        let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
        let (read, found) = files.read_for_unlock().unwrap();
        assert_eq!(read.factor_kind(), expected_kind, "crash at {crash_at}");
        assert_eq!(found.map(|locator| locator.kind()), Some(expected_kind));

        // The completion after a successful unlock under the file's kind.
        files.remove_other_locators(expected_kind).unwrap();
        let other = if expected_kind == 0x01 { 0x10 } else { 0x01 };
        assert!(!files.locator_path(other).exists());
        assert!(files.locator_path(expected_kind).exists());
    }
}

#[test]
fn a_move_from_password_only_to_a_factor_and_back_keeps_the_order() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    files.create(&key_file(0x20), None).unwrap();
    assert_eq!(
        files.change_kind(&wrap_of_kind(0x20), None),
        Err(StoreError::KindMismatch),
        "no change"
    );
    assert_eq!(
        files.change_kind(&wrap_of_kind(0x10), None),
        Err(StoreError::KindMismatch),
        "locator missing"
    );
    files
        .change_kind(&wrap_of_kind(0x10), Some(&locator(0x10)))
        .unwrap();
    assert_eq!(files.read_for_unlock().unwrap().0.factor_kind(), 0x10);
    files.change_kind(&wrap_of_kind(0x20), None).unwrap();
    assert_eq!(files.read_for_unlock().unwrap().1, None);
    assert!(!files.locator_path(0x10).exists());
}

#[test]
fn replacing_the_root_key_keeps_the_kind_and_the_database_key() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    files.create(&key_file(0x20), None).unwrap();
    let stored_database_key = files.read_for_unlock().unwrap().0.database_key;
    assert_eq!(
        files.replace_root_key(&wrap_of_kind(0x10)),
        Err(StoreError::KindMismatch)
    );

    // A different root-key wrap of the same kind: only the root key changes.
    let mut bytes = wrap_of_kind(0x20).to_bytes();
    bytes[40] ^= 0xff;
    let new_root = WrappedRootKey::from_bytes(&bytes).unwrap();
    files.replace_root_key(&new_root).unwrap();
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
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    let mut original = key_file(0x20);
    original.database_key =
        WrappedDatabaseKey::from_bytes(&[[1].as_slice(), &[0x5a; 60]].concat()).unwrap();
    files.create(&original, None).unwrap();
    files
        .change_kind(&wrap_of_kind(0x10), Some(&locator(0x10)))
        .unwrap();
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
        Err(StoreError::InvalidPath)
    ));
}

#[test]
fn creating_over_an_existing_key_file_is_refused_and_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    files.create(&key_file(0x20), None).unwrap();
    let before = std::fs::read(files.key_file_path()).unwrap();
    assert_eq!(
        files.create(&key_file(0x20), None),
        Err(StoreError::AlreadyExists)
    );
    assert_eq!(std::fs::read(files.key_file_path()).unwrap(), before);
}

/// Review SL-R-PS021 r3 (MEDIUM): creating again over an existing T0/T1
/// profile of the same kind fails before any write, so the live locator, the
/// only way back to the hardware key, keeps its bytes.
#[test]
fn creating_again_never_touches_the_live_locator() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    files.create(&key_file(0x01), Some(&locator(0x01))).unwrap();
    let locator_before = std::fs::read(files.locator_path(0x01)).unwrap();
    let key_file_before = std::fs::read(files.key_file_path()).unwrap();

    let other_payload = Locator::new(0x01, vec![0x77; 100]).unwrap();
    assert_eq!(
        files.create(&key_file(0x01), Some(&other_payload)),
        Err(StoreError::AlreadyExists)
    );
    assert_eq!(
        std::fs::read(files.locator_path(0x01)).unwrap(),
        locator_before
    );
    assert_eq!(
        std::fs::read(files.key_file_path()).unwrap(),
        key_file_before
    );
    // An unreadable or oversized key file also counts as an existing profile.
    std::fs::write(files.key_file_path(), vec![0; 4096]).unwrap();
    assert_eq!(
        files.create(&key_file(0x01), Some(&other_payload)),
        Err(StoreError::AlreadyExists)
    );
    assert_eq!(
        std::fs::read(files.locator_path(0x01)).unwrap(),
        locator_before
    );
}

/// A locator left by a creation that crashed before its key file is replaced
/// by the next creation (no key file names it).
#[test]
fn a_crashed_creation_leaves_a_locator_that_the_next_creation_replaces() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    std::fs::write(files.locator_path(0x10), [1, 0x10, 1, 2, 3]).unwrap();
    files.create(&key_file(0x10), Some(&locator(0x10))).unwrap();
    assert_eq!(files.read_for_unlock().unwrap().1, Some(locator(0x10)));
}
