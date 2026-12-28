// SPDX-License-Identifier: AGPL-3.0-only
//! The off-unix answers against real files on the test host: every refusal is
//! `io::ErrorKind::Unsupported`, never `Ok`, and leaves every file as it was;
//! the directory mode setters answer `false` and change nothing.
//!
//! The module is compiled under `cfg(any(test, not(unix)))`, so these bodies
//! run natively on Linux.

use std::io;
use std::path::{Path, PathBuf};

use super::{
    create_exclusive, key_file_facts, link, move_onto, open_data_dir_sidecar, open_key_file,
    open_sidecar, remove_durably, remove_uncommitted, replace, restrict, restrict_directory,
    set_mode, sync_directory,
};

fn is_unsupported<T>(result: &io::Result<T>) -> bool {
    matches!(result, Err(error) if error.kind() == io::ErrorKind::Unsupported)
}

/// A real file of `bytes` at `directory/name`.
fn planted(directory: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = directory.join(name);
    pigeon_test_support::files::write(&path, bytes).expect("a real file");
    path
}

fn bytes_at(path: &Path) -> Vec<u8> {
    std::fs::read(path).expect("the file is still there")
}

#[test]
fn off_unix_an_exclusive_create_creates_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db.rootkey.tmp-0");

    assert!(is_unsupported(&create_exclusive(&path)));

    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "nothing is created"
    );
}

#[test]
fn off_unix_a_directory_sync_is_unsupported() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "profile.db.rootkey", b"wrap");

    assert!(is_unsupported(&sync_directory(&path)));
}

#[test]
fn off_unix_a_replace_moves_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let key_file = planted(directory.path(), "profile.db.rootkey", b"old wrap");
    let temporary = planted(directory.path(), "profile.db.rootkey.tmp", b"new wrap");

    assert!(is_unsupported(&replace(&temporary, &key_file)));

    assert_eq!(bytes_at(&key_file), b"old wrap");
    assert_eq!(bytes_at(&temporary), b"new wrap");
}

#[test]
fn off_unix_an_exclusive_create_links_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let temporary = planted(directory.path(), "profile.db.rootkey.tmp-0", b"wrap");
    let key_file = directory.path().join("profile.db.rootkey");

    assert!(is_unsupported(&link(&temporary, &key_file)));

    assert!(std::fs::symlink_metadata(&key_file).is_err(), "no link");
    assert_eq!(bytes_at(&temporary), b"wrap");
}

#[test]
fn off_unix_a_move_moves_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let staging = planted(directory.path(), "profile.db.creating", b"staged");
    let database = directory.path().join("profile.db");

    assert!(is_unsupported(&move_onto(&staging, &database)));

    assert!(std::fs::symlink_metadata(&database).is_err(), "no move");
    assert_eq!(bytes_at(&staging), b"staged");
}

#[test]
fn off_unix_a_removal_removes_nothing() {
    let directory = tempfile::tempdir().expect("tempdir");
    let key_file = planted(directory.path(), "profile.db.rootkey", b"wrap");

    assert!(is_unsupported(&remove_durably(&key_file)));

    assert_eq!(bytes_at(&key_file), b"wrap");
}

#[test]
fn off_unix_an_uncommitted_file_is_never_removed() {
    let directory = tempfile::tempdir().expect("tempdir");
    let temporary = planted(directory.path(), "profile.db.rootkey.tmp", b"half");

    assert!(is_unsupported(&remove_uncommitted(&temporary)));

    assert_eq!(bytes_at(&temporary), b"half");
}

#[test]
fn off_unix_a_restriction_to_the_owner_is_unsupported() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "profile.db.rootkey", b"wrap");

    assert!(is_unsupported(&restrict(&path)));
}

#[test]
fn off_unix_a_lock_sidecar_restriction_is_unsupported() {
    let directory = tempfile::tempdir().expect("tempdir");
    let sidecar = directory.path().join("profile.db.lock");

    assert!(is_unsupported(&open_sidecar(&sidecar)));

    assert!(
        std::fs::symlink_metadata(&sidecar).is_err(),
        "nothing is created"
    );
}

/// The directory setters have no bits to set: `false`, and the mode stays.
#[test]
fn off_unix_no_directory_mode_is_set() {
    let directory = tempfile::tempdir().expect("tempdir");
    let before = std::fs::metadata(directory.path())
        .expect("metadata")
        .permissions();

    assert!(!restrict_directory(directory.path()).expect("an answer"));
    assert!(!set_mode(directory.path(), 0o777).expect("an answer"));

    assert_eq!(
        std::fs::metadata(directory.path())
            .expect("metadata")
            .permissions(),
        before
    );
}

#[test]
fn off_unix_a_key_file_is_not_opened() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "operator.key", b"key");

    assert!(is_unsupported(&open_key_file(&path)));
}

#[test]
fn off_unix_no_key_file_facts_are_read() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = planted(directory.path(), "operator.key", b"key");
    let file = std::fs::File::open(&path).expect("open");

    assert!(is_unsupported(&key_file_facts(&file)));
}

#[test]
fn off_unix_the_data_directory_sidecar_is_not_created() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("node.lock");

    assert!(is_unsupported(&open_data_dir_sidecar(&path)));
    assert!(!path.exists(), "nothing is created");
}
