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

use std::cell::{Cell, RefCell};
use std::io;
use std::path::{Path, PathBuf};

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_platform::key_files::{
    ReadError, is_owner_only, permission_bits, widen_permission_bits,
};
use pigeon_platform::profile_lock::{LockError, ProfileLock};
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

/// `<db>.locator-<kk>`, derived here from `<db>.rootkey` by the names of ADR
/// 0008 section 2.10: the store no longer hands out the path of a locator
/// (PS-862), so no other module can remove one by its raw path.
fn locator_path(files: &KeyFiles<'_>, kind: u8) -> PathBuf {
    let key_file = files.key_file_path();
    let key_file_name = key_file.file_name().unwrap().to_str().unwrap();
    let database_name = key_file_name.strip_suffix(".rootkey").unwrap();
    key_file.with_file_name(format!("{database_name}.locator-{kind:02x}"))
}

#[test]
fn the_files_are_named_after_the_database_and_the_kind() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    assert_eq!(
        files.key_file_path(),
        directory.path().join("profile.db.rootkey")
    );
    files.create(&key_file(0x01), Some(&locator(0x01))).unwrap();
    assert!(directory.path().join("profile.db.rootkey").exists());
    assert!(directory.path().join("profile.db.locator-01").exists());

    let other = KeyFiles::new(&directory.path().join("other.db"), &PlatformFiles).unwrap();
    other.create(&key_file(0x10), Some(&locator(0x10))).unwrap();
    assert!(directory.path().join("other.db.locator-10").exists());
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
    assert!(is_owner_only(&locator_path(&files, 0x01)).unwrap());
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
    let path = locator_path(&files, 0x10);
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
    std::fs::write(locator_path(&files, 0x01), [1, 0x01, 7]).unwrap();
    assert_eq!(
        files.read_for_unlock().err(),
        Some(StoreError::LocatorUnusable)
    );
}

#[test]
fn a_malformed_key_file_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    for content in [Vec::new(), vec![1; 10], vec![1; 157]] {
        std::fs::write(files.key_file_path(), &content).unwrap();
        assert_eq!(
            files.read_for_unlock().err(),
            Some(StoreError::KeyFileMalformed)
        );
    }
}

/// A profile with a valid key file of `kind`, and the stored bytes.
fn stored_key_file(kind: u8) -> (tempfile::TempDir, Vec<u8>, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    let locator = (kind != 0x20).then(|| locator(kind));
    files.create(&key_file(kind), locator.as_ref()).unwrap();
    let path = files.key_file_path();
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
        Some(StoreError::KeyFileVersionBelowFloor)
    );
    assert_eq!(
        read_error_with(&[0], &path),
        Some(StoreError::KeyFileVersionBelowFloor)
    );
    let huge = vec![0; pigeon_store::key_files::KEY_FILE_MAX_LEN];
    assert_eq!(
        read_error_with(&huge, &path),
        Some(StoreError::KeyFileVersionBelowFloor)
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
            Some(StoreError::KeyFileVersionUnknown),
            "version {version}"
        );
        assert_eq!(
            read_error_with(&[version], &path),
            Some(StoreError::KeyFileVersionUnknown)
        );
        let huge = vec![version; pigeon_store::key_files::KEY_FILE_MAX_LEN];
        assert_eq!(
            read_error_with(&huge, &path),
            Some(StoreError::KeyFileVersionUnknown)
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
        Some(StoreError::KeyFileMalformed)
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

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.step()?;
        PlatformFiles.restrict_to_owner(path)
    }
}

/// ADR 0008 section 2.10 "Changing the kind": a crash before step 1, between
/// 1 and 2, and between 2 and 3 always leaves a key file whose kind has its
/// locator; the stray locator stays (it goes only after a real unlock under
/// the file's kind, PS-247: `tests/database.rs`,
/// `the_locators_of_other_kinds_go_only_after_an_unlock_under_the_stored_kind`).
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
        let mut profile_lock = ProfileLock::acquire(&database).unwrap();
        let result = KeyFiles::new(&database, &crashing).unwrap().change_kind(
            &mut profile_lock,
            &wrap_of_kind(0x01),
            Some(&locator(0x01)),
        );
        assert_eq!(
            result.is_err(),
            crash_at != usize::MAX,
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
        assert!(locator_path(&files, expected_kind).exists());
        assert_eq!(
            locator_path(&files, other).exists(),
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
    files.create(&key_file(0x20), None).unwrap();
    assert_eq!(
        files.change_kind(&mut profile_lock, &wrap_of_kind(0x20), None),
        Err(StoreError::KindMismatch),
        "no change"
    );
    assert_eq!(
        files.change_kind(&mut profile_lock, &wrap_of_kind(0x10), None),
        Err(StoreError::KindMismatch),
        "locator missing"
    );
    files
        .change_kind(&mut profile_lock, &wrap_of_kind(0x10), Some(&locator(0x10)))
        .unwrap();
    assert_eq!(files.read_for_unlock().unwrap().0.factor_kind(), 0x10);
    files
        .change_kind(&mut profile_lock, &wrap_of_kind(0x20), None)
        .unwrap();
    assert_eq!(files.read_for_unlock().unwrap().1, None);
    assert!(!locator_path(&files, 0x10).exists());
}

#[test]
fn replacing_the_root_key_keeps_the_kind_and_the_database_key() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    files.create(&key_file(0x20), None).unwrap();
    let stored_database_key = files.read_for_unlock().unwrap().0.database_key;
    assert_eq!(
        files.replace_root_key(&mut profile_lock, &wrap_of_kind(0x10)),
        Err(StoreError::KindMismatch)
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
    files.create(&original, None).unwrap();
    files
        .change_kind(&mut profile_lock, &wrap_of_kind(0x10), Some(&locator(0x10)))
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
    let locator_before = std::fs::read(locator_path(&files, 0x01)).unwrap();
    let key_file_before = std::fs::read(files.key_file_path()).unwrap();

    let other_payload = Locator::new(0x01, vec![0x77; 100]).unwrap();
    assert_eq!(
        files.create(&key_file(0x01), Some(&other_payload)),
        Err(StoreError::AlreadyExists)
    );
    assert_eq!(
        std::fs::read(locator_path(&files, 0x01)).unwrap(),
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
        std::fs::read(locator_path(&files, 0x01)).unwrap(),
        locator_before
    );
}

/// A locator left by a creation that crashed before its key file is replaced
/// by the next creation (no key file names it).
#[test]
fn a_crashed_creation_leaves_a_locator_that_the_next_creation_replaces() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    std::fs::write(locator_path(&files, 0x10), [1, 0x10, 1, 2, 3]).unwrap();
    files.create(&key_file(0x10), Some(&locator(0x10))).unwrap();
    assert_eq!(files.read_for_unlock().unwrap().1, Some(locator(0x10)));
}

/// PS-248 (ADR 0008 section 2.10): a wider mode is not refused at read; the
/// key file and the locator of its kind are listed once, and only the caller's
/// explicit [`KeyFiles::restrict_to_owner`] after a successful unlock sets
/// them back to 0600.
#[test]
fn a_wider_mode_is_listed_and_restricted_only_on_request() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    files.create(&key_file(0x10), Some(&locator(0x10))).unwrap();
    for path in [files.key_file_path(), locator_path(&files, 0x10)] {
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
        Some(files.key_file_path().display().to_string())
    );
    assert_eq!(
        reported.last().map(|(file, _)| file.to_string()),
        Some(locator_path(&files, 0x10).display().to_string())
    );
    assert!(
        reported
            .iter()
            .all(|(_, owner_only)| owner_only == &Ok(false)),
        "still wide: {reported:?}"
    );
    assert!(
        !is_owner_only(&files.key_file_path()).unwrap(),
        "still wide"
    );
    assert_eq!(permission_bits(&files.key_file_path()).unwrap(), 0o644);

    files.restrict_to_owner(0x10).unwrap();

    assert!(
        files
            .owner_only_modes(0x10)
            .iter()
            .all(|(_, owner_only)| owner_only == &Ok(true)),
        "not tightened"
    );
    assert!(is_owner_only(&files.key_file_path()).unwrap());
    assert_eq!(permission_bits(&files.key_file_path()).unwrap(), 0o600);
    assert!(is_owner_only(&locator_path(&files, 0x10)).unwrap());
    assert_eq!(permission_bits(&locator_path(&files, 0x10)).unwrap(), 0o600);
}

/// Card PS-862 (review SL-PS862): the mode report names both files of a
/// kind with a locator (the key file, then the locator) and only the key file
/// for T2, as shown text: a `ReportedKeyFile` is displayed, not a path to act
/// on.
#[test]
fn the_mode_report_shows_the_key_file_and_the_locator_of_the_kind() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    files.create(&key_file(0x10), Some(&locator(0x10))).unwrap();

    let reported = files.owner_only_modes(0x10);
    let shown: Vec<String> = reported.iter().map(|(file, _)| file.to_string()).collect();
    assert_eq!(
        shown,
        [
            files.key_file_path().display().to_string(),
            locator_path(&files, 0x10).display().to_string(),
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
    assert_eq!(shown, [files.key_file_path().display().to_string()]);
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

    fn write_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(path, bytes)
    }

    fn create_new_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(path, bytes)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.remove(path)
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
}

/// Review PS-248 finding 2: a key file that cannot be tightened must not skip
/// the locator of its kind, and the first error still reaches the caller.
#[test]
fn a_failed_restrict_of_the_key_file_still_tightens_the_locator() {
    let directory = tempfile::tempdir().unwrap();
    let files = KeyFiles::new(&directory.path().join("profile.db"), &PlatformFiles).unwrap();
    files.create(&key_file(0x10), Some(&locator(0x10))).unwrap();
    for path in [files.key_file_path(), locator_path(&files, 0x10)] {
        if !widen_permission_bits(&path).unwrap() {
            // No permission bits to widen here: the profile ACL protects them.
            return;
        }
    }
    let key_file = files.key_file_path();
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
    assert_eq!(permission_bits(&locator_path(&files, 0x10)).unwrap(), 0o600);
}

// ---- PS-862 (SL-PS842H): a kind change or re-wrap takes the lock of its database ----

/// The real file system, counting every call of every operation, reads
/// included: a refusal "before any read, write or remove" leaves it at zero.
#[derive(Default)]
struct CountingFiles {
    calls: Cell<usize>,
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

    fn write_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.count();
        PlatformFiles.write_atomically(path, bytes)
    }

    fn create_new_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.count();
        PlatformFiles.create_new_atomically(path, bytes)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.count();
        PlatformFiles.remove(path)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        self.count();
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.count();
        PlatformFiles.restrict_to_owner(path)
    }
}

/// Two profiles side by side in one directory (`one.db` of kind T1 with its
/// locator, `two.db` likewise), each with the bytes of its files.
fn two_profiles_of_kind_t1(directory: &Path) -> [(PathBuf, Vec<Vec<u8>>); 2] {
    ["one.db", "two.db"].map(|name| {
        let database = directory.join(name);
        let files = KeyFiles::new(&database, &PlatformFiles).unwrap();
        files.create(&key_file(0x10), Some(&locator(0x10))).unwrap();
        let bytes = files_of(&files);
        (database, bytes)
    })
}

/// The bytes of the key file and of every locator a profile could have.
fn files_of(files: &KeyFiles<'_>) -> Vec<Vec<u8>> {
    let mut paths = vec![files.key_file_path()];
    paths.extend([0x01, 0x02, 0x03, 0x04, 0x10].map(|kind| locator_path(files, kind)));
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
        files_of_two.change_kind(&mut lock_of_one, &wrap_of_kind(0x01), Some(&locator(0x01))),
        Err(StoreError::LockOfAnotherDatabase)
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    let unchanged = KeyFiles::new(&two, &PlatformFiles).unwrap();
    assert!(
        files_of(&unchanged) == two_before,
        "the files of two.db stay"
    );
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
        Err(StoreError::LockOfAnotherDatabase)
    );
    assert_eq!(counting.calls.get(), 0, "no read, write or remove");
    let unchanged = KeyFiles::new(&two, &PlatformFiles).unwrap();
    assert!(
        files_of(&unchanged) == two_before,
        "the files of two.db stay"
    );
}

/// The lock of a database in another directory is refused too (a profile of
/// the same name elsewhere).
#[test]
fn a_kind_change_with_the_lock_of_a_same_named_database_elsewhere_is_refused() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let database = second.path().join("profile.db");
    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .create(&key_file(0x20), None)
        .unwrap();
    let mut lock_elsewhere = ProfileLock::acquire(&first.path().join("profile.db")).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::new(&database, &counting).unwrap().change_kind(
            &mut lock_elsewhere,
            &wrap_of_kind(0x10),
            Some(&locator(0x10)),
        ),
        Err(StoreError::LockOfAnotherDatabase)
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
        let second = ProfileLock::acquire(&self.database);
        self.refused_while_running
            .borrow_mut()
            .push(matches!(second, Err(LockError::AlreadyHeld)));
        drop(second);
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(path, bytes)
    }

    fn create_new_atomically(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(path, bytes)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.remove(path)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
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
    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .create(&key_file(0x10), Some(&locator(0x10)))
        .unwrap();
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
    KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .create(&key_file(0x10), Some(&locator(0x10)))
        .unwrap();
    let mut profile_lock = ProfileLock::acquire(&database).unwrap();
    let second_opener = SecondOpener {
        database: database.clone(),
        refused_while_running: RefCell::new(Vec::new()),
    };

    KeyFiles::new(&database, &second_opener)
        .unwrap()
        .change_kind(&mut profile_lock, &wrap_of_kind(0x01), Some(&locator(0x01)))
        .unwrap();

    let attempts = second_opener.refused_while_running.into_inner();
    assert!(!attempts.is_empty(), "the kind change read its key file");
    assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
}
