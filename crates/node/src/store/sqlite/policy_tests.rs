// SPDX-License-Identifier: AGPL-3.0-only
//! The storage policy of `mailboxes.db` (PS-559, [`crate::storage_policy`]): one
//! test per setting on the connection the store really uses, a disk oracle for
//! `secure_delete` that reads the raw files as a stolen disk would, and the
//! open that must fail when the policy does not take hold. The oracle's control
//! runs the same steps with `secure_delete` off and must find the blob.

use std::{fs, path::Path};

use pigeon_proto::mailbox_id::MailboxId;
use rusqlite::Connection;

use super::SqliteMailboxStore;
use crate::store::ProvenBlob;
use crate::store::{
    MailboxStore as _, PutOutcome, StoreLimits,
    tests::{id, proof_for},
};

const MARKER: &[u8] = b"PS559-MAILBOX-BLOB-MARKER-";
const ROOMY: StoreLimits = StoreLimits {
    max_total_bytes: 1_000_000,
    max_blobs_per_mailbox: 10,
    mailbox_slots: None,
};

/// A recognizable blob larger than a page, so it spans overflow pages.
fn marked_blob() -> Vec<u8> {
    MARKER.iter().copied().cycle().take(20_000).collect()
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

fn put_marked(store: &SqliteMailboxStore, mailbox_id: &MailboxId) {
    let blob = marked_blob();
    let proof = proof_for(mailbox_id, &blob);
    let outcome = store
        .put(mailbox_id, &ProvenBlob::new(&blob, proof))
        .unwrap();
    assert_eq!(outcome, PutOutcome::Stored);
}

/// `PRAGMA name` on the connection the store itself uses.
fn setting_of_store(store: &SqliteMailboxStore, name: &str) -> rusqlite::types::Value {
    crate::store::lock(&store.inner)
        .conn
        .query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))
        .unwrap()
}

fn open_in(directory: &Path) -> SqliteMailboxStore {
    SqliteMailboxStore::open(&directory.join("mailboxes.db"), ROOMY).unwrap()
}

#[test]
fn the_store_opens_with_secure_delete_on() {
    let directory = tempfile::tempdir().unwrap();
    let store = open_in(directory.path());
    assert_eq!(
        setting_of_store(&store, "secure_delete"),
        rusqlite::types::Value::Integer(1)
    );
}

#[test]
fn the_store_opens_with_a_rollback_journal_and_leaves_no_wal_file() {
    let directory = tempfile::tempdir().unwrap();
    let store = open_in(directory.path());
    put_marked(&store, &id(1));
    assert_eq!(
        setting_of_store(&store, "journal_mode"),
        rusqlite::types::Value::Text("delete".to_owned())
    );
    // A second connection reports the persistent mode of the file.
    let from_file: String = Connection::open(directory.path().join("mailboxes.db"))
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(from_file, "delete");
    assert_eq!(file_names(directory.path()), ["mailboxes.db"]);
}

#[test]
fn the_store_opens_with_full_synchronous() {
    let directory = tempfile::tempdir().unwrap();
    let store = open_in(directory.path());
    assert_eq!(
        setting_of_store(&store, "synchronous"),
        rusqlite::types::Value::Integer(2)
    );
}

#[test]
fn the_store_opens_with_temporary_files_in_memory() {
    let directory = tempfile::tempdir().unwrap();
    let store = open_in(directory.path());
    assert_eq!(
        setting_of_store(&store, "temp_store"),
        rusqlite::types::Value::Integer(2)
    );
}

#[test]
fn a_deleted_blob_leaves_no_bytes_on_the_disk() {
    let directory = tempfile::tempdir().unwrap();
    let store = open_in(directory.path());
    put_marked(&store, &id(1));
    assert!(contains(&disk_bytes(directory.path()), MARKER), "oracle");
    crate::store::lock(&store.inner)
        .conn
        .execute("DELETE FROM blobs", [])
        .unwrap();
    assert!(!contains(&disk_bytes(directory.path()), MARKER));
}

/// Negative control: the same steps with `secure_delete` switched off on the
/// store's own connection leave the blob in a free page.
#[test]
fn control_with_secure_delete_off_the_deleted_blob_is_still_on_the_disk() {
    let directory = tempfile::tempdir().unwrap();
    let store = open_in(directory.path());
    put_marked(&store, &id(1));
    let guard = crate::store::lock(&store.inner);
    guard
        .conn
        .execute_batch("PRAGMA secure_delete = OFF; DELETE FROM blobs;")
        .unwrap();
    assert!(contains(&disk_bytes(directory.path()), MARKER));
}

#[test]
fn a_database_an_earlier_node_left_in_wal_mode_is_switched_to_the_rollback_journal() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mailboxes.db");
    drop(open_in(directory.path()));
    {
        let earlier = Connection::open(&path).unwrap();
        earlier
            .query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
            .unwrap();
    }
    let store = open_in(directory.path());
    put_marked(&store, &id(1));
    assert_eq!(
        setting_of_store(&store, "journal_mode"),
        rusqlite::types::Value::Text("delete".to_owned())
    );
    assert_eq!(file_names(directory.path()), ["mailboxes.db"]);
}

#[test]
fn the_open_fails_when_another_handle_keeps_the_file_in_wal_mode() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mailboxes.db");
    drop(open_in(directory.path()));
    // A WAL cannot be left while a second connection has the file open.
    let holder = Connection::open(&path).unwrap();
    holder
        .query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
        .unwrap();
    holder
        .query_row("SELECT COUNT(*) FROM sqlite_master", [], |_| Ok(()))
        .unwrap();
    // The switch back to the rollback journal is refused while the holder is
    // open (after the five second busy timeout), so the open fails instead of
    // running on a WAL.
    assert!(SqliteMailboxStore::open(&path, ROOMY).is_err());
    let journal_mode: String = holder
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode, "wal", "the holder's file was not touched");
}
