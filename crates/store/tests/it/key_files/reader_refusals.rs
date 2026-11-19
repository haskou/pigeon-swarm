// SPDX-License-Identifier: AGPL-3.0-only
//! The reader's refusals of a malformed or newer key file and of a locator over its cap.

use super::support::{create, key_file, key_file_path, locator};
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFiles, Locator, PlatformFiles};
use std::path::Path;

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
