// SPDX-License-Identifier: AGPL-3.0-only
//! The storage policy of the intro database (SL-PS499-r2 follow-up): a deleted
//! or expired blob is not left in a free page and no WAL keeps it. The oracle
//! reads the raw file, as a stolen disk would; the control runs the same steps
//! with `secure_delete` off and must find the blob, so the oracle is proven to
//! look in the right place.

use std::{fs, path::Path};

use pigeon_proto::mailbox_v1::IntroQueueKey;
use rusqlite::Connection;

use super::{IntroStore, QueueKind};
use crate::storage_policy::{apply_policy, verify_policy};

/// A recognizable blob larger than a page, so it spans overflow pages.
fn marked_blob() -> Vec<u8> {
    b"PS515-INTRO-BLOB-MARKER-"
        .iter()
        .copied()
        .cycle()
        .take(20_000)
        .collect()
}

const MARKER: &[u8] = b"PS515-INTRO-BLOB-MARKER-";

fn queue() -> IntroQueueKey {
    IntroQueueKey::new([7; 32])
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Every file of the database directory, concatenated: the database, and a
/// journal or WAL if one were left.
fn disk_bytes(directory: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        all.extend(fs::read(entry.unwrap().path()).unwrap());
    }
    all
}

fn file_names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn pragma(store_path: &Path, name: &str) -> String {
    // A separate connection reports the persistent `journal_mode`; the
    // per-connection `secure_delete` is checked on the store itself below.
    Connection::open(store_path)
        .unwrap()
        .query_row(&format!("PRAGMA {name}"), [], |row| {
            row.get::<_, rusqlite::types::Value>(0)
        })
        .map(|value| format!("{value:?}"))
        .unwrap()
}

#[test]
fn the_store_opens_with_a_rollback_journal_and_no_wal_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    let store = IntroStore::open(&path).unwrap();
    store
        .insert(&queue(), QueueKind::Stranger, 1, &marked_blob())
        .unwrap();
    assert_eq!(pragma(&path, "journal_mode"), "Text(\"delete\")");
    assert_eq!(file_names(directory.path()), ["intro.db"]);
}

#[test]
fn a_confirmed_blob_leaves_no_bytes_on_the_disk() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    let store = IntroStore::open(&path).unwrap();
    store
        .insert(&queue(), QueueKind::Stranger, 1, &marked_blob())
        .unwrap();
    let live = store.read(&queue(), 0, 10, usize::MAX).unwrap();
    assert!(contains(&disk_bytes(directory.path()), MARKER), "oracle");
    store.delete_blobs(&queue(), &[live[0].id]).unwrap();
    assert!(!contains(&disk_bytes(directory.path()), MARKER));
}

#[test]
fn an_expired_blob_leaves_no_bytes_on_the_disk() {
    let directory = tempfile::tempdir().unwrap();
    let store = IntroStore::open(&directory.path().join("intro.db")).unwrap();
    store
        .insert(&queue(), QueueKind::Stranger, 1, &marked_blob())
        .unwrap();
    assert!(contains(&disk_bytes(directory.path()), MARKER), "oracle");
    assert_eq!(store.delete_older_than(2).unwrap().len(), 1);
    assert!(!contains(&disk_bytes(directory.path()), MARKER));
}

#[test]
fn a_purged_queue_leaves_no_bytes_on_the_disk() {
    let directory = tempfile::tempdir().unwrap();
    let store = IntroStore::open(&directory.path().join("intro.db")).unwrap();
    store
        .insert(&queue(), QueueKind::Linking, 1, &marked_blob())
        .unwrap();
    assert!(contains(&disk_bytes(directory.path()), MARKER), "oracle");
    store.delete_queue(&queue()).unwrap();
    assert!(!contains(&disk_bytes(directory.path()), MARKER));
}

/// Negative control: the same steps on a database with `secure_delete` off and
/// the WAL on (the store's policy before this card) leave the blob readable.
#[test]
fn control_without_the_policy_the_deleted_blob_is_still_on_the_disk() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control.db");
    let connection = Connection::open(&path).unwrap();
    connection
        .query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
        .unwrap();
    connection
        .execute_batch(
            "PRAGMA secure_delete = OFF; PRAGMA synchronous = NORMAL;
             CREATE TABLE intro_blobs (id INTEGER PRIMARY KEY, blob BLOB NOT NULL);",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO intro_blobs (blob) VALUES (?1)",
            [marked_blob()],
        )
        .unwrap();
    connection.execute("DELETE FROM intro_blobs", []).unwrap();
    // Not closed: a checkpoint on close would not zero the free pages either.
    assert!(contains(&disk_bytes(directory.path()), MARKER));
    drop(connection);
}

/// A connection with the whole policy applied except `exception`, which is set
/// by the caller.
fn connection_with_policy_but(exception: &str) -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    apply_policy(&connection).unwrap();
    connection.execute_batch(exception).unwrap();
    connection
}

#[test]
fn the_applied_policy_reads_back_as_held() {
    let connection = Connection::open_in_memory().unwrap();
    apply_policy(&connection).unwrap();
    verify_policy(&connection).unwrap();
}

#[test]
fn a_connection_that_does_not_sync_fully_fails_the_policy_check() {
    let connection = connection_with_policy_but("PRAGMA synchronous = NORMAL;");
    assert!(verify_policy(&connection).is_err());
}

#[test]
fn a_connection_with_temporary_files_fails_the_policy_check() {
    let connection = connection_with_policy_but("PRAGMA temp_store = FILE;");
    assert!(verify_policy(&connection).is_err());
}

#[test]
fn a_connection_with_secure_delete_off_fails_the_policy_check() {
    let connection = connection_with_policy_but("PRAGMA secure_delete = OFF;");
    assert!(verify_policy(&connection).is_err());
}
