// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox database refuses to open on corrupt quota rows (ADR 0021
//! sections 2.8 and 2.14; spec section 4.5, "Mailbox byte share"). The byte
//! totals that the quota reads on every write are rebuilt from the file when the
//! store opens, so a row that cannot be counted must stop the open: counting it
//! as 0, wrapping the sum or saturating it would reset the quota (fail open).
//!
//! Every database here is a real `SQLite` file made by the store itself, closed,
//! and then given a planted row (or a planted copy of a table) through a second
//! connection, the way a damaged file or an older build would leave it. Each
//! failing open has a twin of the same construction that opens, or fails for
//! another reason, so a test cannot pass because the setup was broken.

use std::path::{Path, PathBuf};

use pigeon_node::store::{SqliteMailboxStore, StoreLimits};
use pigeon_platform::error_chain::chain_text;
use rusqlite::{Connection, params};

/// Room for the blobs of the healthy twins; no slots, so the share is the total
/// over the mailboxes the file holds.
const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 20,
    max_blobs_per_mailbox: 10,
    mailbox_slots: None,
};

/// The size column of a planted row: the largest a signed 64-bit integer holds.
const HUGE_LEN: i64 = i64::MAX;

/// A mailbox database file with the store's schema and no rows, and the
/// directory that holds it.
fn empty_database() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mailboxes.db");
    drop(SqliteMailboxStore::open(&path, LIMITS).unwrap());
    (directory, path)
}

/// A second connection to the file, as a damaged file or another tool has.
fn plant(path: &Path) -> Connection {
    Connection::open(path).unwrap()
}

/// A blob row for `mailbox_id` that claims `len` bytes. The row holds one byte
/// of blob: the quota is rebuilt from `len`, so the planted size does not need
/// the bytes, and `tag` makes the digest of each row its own.
fn plant_blob(connection: &Connection, mailbox_id: &[u8], len: i64, tag: u8) {
    connection
        .execute(
            "INSERT INTO blobs (mailbox_id, len, blob, digest, proof) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                mailbox_id,
                len,
                [tag].as_slice(),
                [tag; 32].as_slice(),
                [tag; 72].as_slice()
            ],
        )
        .unwrap();
}

/// A confirmed-set entry of `mailbox_id`.
fn plant_confirmed(connection: &Connection, mailbox_id: &[u8], tag: u8) -> rusqlite::Result<usize> {
    connection.execute(
        "INSERT INTO mailbox_confirmed (mailbox_id, digest, confirm_ts_ms) VALUES (?1, ?2, ?3)",
        params![mailbox_id, [tag; 32].as_slice(), [0_u8; 8].as_slice()],
    )
}

/// The text of the error the open at `path` fails with.
fn open_error(path: &Path) -> String {
    chain_text(
        &SqliteMailboxStore::open(path, LIMITS).expect_err("the open must refuse this database"),
    )
}

/// The `mailbox_confirmed` table of the store's schema, without the `CHECK` on
/// the mailbox id, in place of the one the store made: a table an earlier build
/// or another tool could have left. Its indexes are made again.
fn replace_confirmed_table_without_the_id_check(connection: &Connection) {
    connection
        .execute_batch(
            "DROP TABLE mailbox_confirmed;
             CREATE TABLE mailbox_confirmed (
                 seq           INTEGER PRIMARY KEY AUTOINCREMENT,
                 mailbox_id    BLOB NOT NULL,
                 digest        BLOB NOT NULL CHECK (length(digest) = 32),
                 confirm_ts_ms BLOB NOT NULL CHECK (length(confirm_ts_ms) = 8)
             );
             CREATE UNIQUE INDEX mailbox_confirmed_by_digest
                 ON mailbox_confirmed (mailbox_id, digest);
             CREATE INDEX mailbox_confirmed_by_age
                 ON mailbox_confirmed (mailbox_id, confirm_ts_ms, seq);",
        )
        .unwrap();
}

#[test]
fn a_blob_row_with_a_31_byte_mailbox_id_fails_the_open_as_a_corrupt_database() {
    let (_directory, path) = empty_database();
    plant_blob(&plant(&path), &[0x31; 31], 10, 1);
    let error = open_error(&path);
    assert!(
        error.contains("corrupt database: a blob with a mailbox id that is not 32 bytes"),
        "{error}"
    );
}

#[test]
fn control_a_blob_row_with_a_32_byte_mailbox_id_opens() {
    let (_directory, path) = empty_database();
    plant_blob(&plant(&path), &[0x32; 32], 10, 1);
    assert!(SqliteMailboxStore::open(&path, LIMITS).is_ok());
}

#[test]
fn a_confirmed_entry_with_a_31_byte_mailbox_id_fails_the_open_as_a_corrupt_database() {
    let (_directory, path) = empty_database();
    let connection = plant(&path);
    replace_confirmed_table_without_the_id_check(&connection);
    assert_eq!(plant_confirmed(&connection, &[0x31; 31], 1).unwrap(), 1);
    let error = open_error(&path);
    assert!(
        error
            .contains("corrupt database: a confirmed entry with a mailbox id that is not 32 bytes"),
        "{error}"
    );
}

#[test]
fn control_the_table_of_the_store_refuses_the_31_byte_entry_and_a_32_byte_one_opens() {
    let (_directory, path) = empty_database();
    let connection = plant(&path);
    // With its own `CHECK` the table never holds the row the test above plants.
    assert!(plant_confirmed(&connection, &[0x31; 31], 1).is_err());
    replace_confirmed_table_without_the_id_check(&connection);
    assert_eq!(plant_confirmed(&connection, &[0x32; 32], 2).unwrap(), 1);
    assert!(SqliteMailboxStore::open(&path, LIMITS).is_ok());
}

#[test]
fn three_blob_rows_of_len_i64_max_in_three_mailboxes_fail_the_open_at_the_total() {
    let (_directory, path) = empty_database();
    let connection = plant(&path);
    for tag in 1..=3 {
        plant_blob(&connection, &[tag; 32], HUGE_LEN, tag);
    }
    let error = open_error(&path);
    assert!(
        error.contains("corrupt database: a total blob size that overflows"),
        "{error}"
    );
}

#[test]
fn control_two_blob_rows_of_len_i64_max_do_not_overflow_the_total_at_the_blob_sum() {
    // Two such sums still fit in 64 bits, so the open stops later and for
    // another reason (no mailbox could hold its share): it is the third row
    // that the test above needs, and neither a saturated nor a wrapped total
    // gives the same message.
    let (_directory, path) = empty_database();
    let connection = plant(&path);
    for tag in 1..=2 {
        plant_blob(&connection, &[tag; 32], HUGE_LEN, tag);
    }
    let error = open_error(&path);
    assert!(!error.contains("overflows"), "{error}");
    assert!(error.contains("--max-total-bytes"), "{error}");
}

#[test]
fn two_blob_rows_of_len_i64_max_and_a_confirmed_entry_fail_the_open_at_the_total() {
    let (_directory, path) = empty_database();
    let connection = plant(&path);
    for tag in 1..=2 {
        plant_blob(&connection, &[tag; 32], HUGE_LEN, tag);
    }
    // The 40 bytes of one confirmed entry carry the total of the two blob sums
    // over 2^64 - 1; the entry's own mailbox holds no blob.
    assert_eq!(plant_confirmed(&connection, &[0x03; 32], 3).unwrap(), 1);
    let error = open_error(&path);
    assert!(
        error.contains("corrupt database: a total size that overflows"),
        "{error}"
    );
}

#[test]
fn control_a_node_that_holds_a_blob_and_a_confirmed_entry_in_one_mailbox_opens() {
    let (_directory, path) = empty_database();
    let connection = plant(&path);
    plant_blob(&connection, &[0x01; 32], 100, 1);
    assert_eq!(plant_confirmed(&connection, &[0x01; 32], 2).unwrap(), 1);
    let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
    assert_eq!(store.mailbox_byte_cap(), LIMITS.max_total_bytes);
}
