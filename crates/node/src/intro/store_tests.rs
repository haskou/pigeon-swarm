// SPDX-License-Identifier: AGPL-3.0-only
//! Two properties of the intro store that `ConfirmLinkingIntro` relies on
//! (SL-PS827 items 2 and 4; ADR 0025 section 2.6.8):
//!
//! - an id is never issued twice for the life of the file, so a confirm that
//!   deletes by the ids of a window read before the lock was dropped can never
//!   hit a blob written after that read (`AUTOINCREMENT`; without it `SQLite`
//!   reissues `max(id) + 1` once the newest row is gone);
//! - `delete_blobs` is one transaction: a failure part way deletes nothing, so
//!   the caller, which releases the writers' shares only on success, never
//!   keeps counting a blob that is gone.

use pigeon_proto::mailbox_v1::IntroQueueKey;
use rusqlite::Connection;

use super::{IntroStore, QueueKind, store::IntroBlobId};

fn queue() -> IntroQueueKey {
    IntroQueueKey::new([0x27; 32])
}

/// Inserts two blobs, deletes the newer one with `delete`, inserts again and
/// returns (the deleted id, the new id).
fn reissue_after_deleting_the_newest(
    insert: impl Fn(&[u8]) -> i64,
    delete: impl FnOnce(i64),
) -> (i64, i64) {
    insert(b"older");
    let newest = insert(b"newest");
    delete(newest);
    (newest, insert(b"after"))
}

fn insert_into(store: &IntroStore) -> impl Fn(&[u8]) -> i64 + '_ {
    |blob| {
        store
            .insert(&queue(), QueueKind::Linking, 1, blob)
            .unwrap()
            .get()
    }
}

#[test]
fn an_id_is_never_reissued_after_the_newest_blob_is_confirmed() {
    let store = IntroStore::open_in_memory().unwrap();
    let (deleted, next) = reissue_after_deleting_the_newest(insert_into(&store), |id| {
        store
            .delete_blobs(&queue(), &[IntroBlobId::new(id)])
            .unwrap();
    });
    assert!(next > deleted, "id {deleted} was issued again as {next}");
}

#[test]
fn an_id_is_never_reissued_after_the_queue_is_closed_and_the_file_reopened() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    let deleted = {
        let store = IntroStore::open(&path).unwrap();
        let insert = insert_into(&store);
        insert(b"older");
        let newest = insert(b"newest");
        store.delete_queue(&queue()).unwrap();
        newest
    };
    let reopened = IntroStore::open(&path).unwrap();
    let next = insert_into(&reopened)(b"after");
    assert!(next > deleted, "id {deleted} was issued again as {next}");
}

/// Negative control: the same steps on the same table without
/// `AUTOINCREMENT` do reissue the deleted id, so the two tests above would
/// catch the keyword being dropped from the schema.
#[test]
fn without_autoincrement_the_same_steps_reissue_the_deleted_id() {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch("CREATE TABLE intro_blobs (id INTEGER PRIMARY KEY, blob BLOB NOT NULL);")
        .unwrap();
    let insert = |blob: &[u8]| {
        connection
            .execute("INSERT INTO intro_blobs (blob) VALUES (?1)", [blob])
            .unwrap();
        connection.last_insert_rowid()
    };
    let (deleted, next) = reissue_after_deleting_the_newest(insert, |id| {
        connection
            .execute("DELETE FROM intro_blobs WHERE id = ?1", [id])
            .unwrap();
    });
    assert_eq!(next, deleted);
}

/// A failure on the second delete of a confirm: the first delete is rolled
/// back too. The failure is a trigger planted through a second connection to
/// the file, so the store's own code runs unchanged.
#[test]
fn a_delete_that_fails_part_way_deletes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    let store = IntroStore::open(&path).unwrap();
    let first = store
        .insert(&queue(), QueueKind::Linking, 1, b"first")
        .unwrap();
    let second = store
        .insert(&queue(), QueueKind::Linking, 1, b"second")
        .unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch(&format!(
            "CREATE TRIGGER planted_failure BEFORE DELETE ON intro_blobs \
             WHEN old.id = {} BEGIN SELECT RAISE(ABORT, 'planted'); END;",
            second.get()
        ))
        .unwrap();
    assert!(store.delete_blobs(&queue(), &[first, second]).is_err());
    assert_eq!(store.usage().unwrap().len(), 2);
}

/// Control of the test above: without the planted failure the same call
/// deletes both blobs.
#[test]
fn the_same_delete_without_the_planted_failure_deletes_both_blobs() {
    let directory = tempfile::tempdir().unwrap();
    let store = IntroStore::open(&directory.path().join("intro.db")).unwrap();
    let first = store
        .insert(&queue(), QueueKind::Linking, 1, b"first")
        .unwrap();
    let second = store
        .insert(&queue(), QueueKind::Linking, 1, b"second")
        .unwrap();
    assert_eq!(
        store
            .delete_blobs(&queue(), &[first, second])
            .unwrap()
            .len(),
        2
    );
    assert_eq!(store.usage().unwrap().len(), 0);
}
