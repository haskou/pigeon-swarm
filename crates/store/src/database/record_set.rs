// SPDX-License-Identifier: AGPL-3.0-only
//! The tables of a profile database and the head row of its record set (ADR
//! 0002 section 2.12).
//!
//! `SQLCipher` authenticates each page on its own, so a page of an older copy
//! of the file, put back at its own place, passes its HMAC. The head row holds
//! the write counter `W` and the keyed sum `S` of the tags of every record;
//! each row change updates it in the same transaction, and every open sums the
//! tags of the rows again and refuses a file whose sum differs, whose rows do
//! not come in strictly increasing name order, or whose pages fail
//! `PRAGMA quick_check` (a freelist trunk or page 1 whose free list or page
//! count differs from the current file included)
//! ([`StoreError::RecordSetAuthentication`]). Putting back some pages of an
//! older copy then fails the open unless the rows seen are the whole set of
//! one committed state in a valid search tree with its own free pages, which
//! is a rollback of the whole file, or, for an overflow page, fails the read
//! of its record.
//!
//! The head row is 40 bytes on its own table page, never on an overflow page,
//! so a spliced page can only put back an older genuine head. The tables are
//! made once, at the creation of the profile, with the head of the empty set;
//! an open never makes a table, and a file without both tables or without its
//! head is refused. The first row after them is the format record (module
//! `profile_format`).

use pigeon_crypto::local_protection::record_tag::{RecordKeys, RecordSetSum, RecordTag};
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior};

use crate::error::StoreError;

/// The tables of a profile and the head of the empty record set. `seq` and
/// `tag` come before `value`, so they stay in the local part of a cell and
/// the open reads them without the overflow pages of the value.
pub(super) const SCHEMA: &str = "\
    CREATE TABLE records (name TEXT PRIMARY KEY NOT NULL, \
        seq INTEGER NOT NULL CHECK (seq > 0), \
        tag BLOB NOT NULL CHECK (length(tag) = 32), \
        value BLOB NOT NULL) WITHOUT ROWID;\
    CREATE TABLE record_set (slot INTEGER PRIMARY KEY CHECK (slot = 0), \
        writes INTEGER NOT NULL CHECK (writes >= 0), \
        sum BLOB NOT NULL CHECK (length(sum) = 32));\
    INSERT INTO record_set (slot, writes, sum) VALUES (0, 0, zeroblob(32));";

/// The two tables an open requires, in `sqlite_schema`.
const TABLE_COUNT: &str =
    "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name IN ('records', 'record_set')";

/// The head row: the write counter `W` and the sum `S`.
pub(super) struct Head {
    /// The sequence number of the last row write; the next one takes `W + 1`.
    pub(super) writes: u64,
    /// The keyed sum over the tags of every row.
    pub(super) sum: RecordSetSum,
}

/// Makes the tables and the head of the empty set in one transaction, on the
/// new, empty file of a profile.
pub(super) fn create(connection: &Connection) -> Result<(), StoreError> {
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    transaction.execute_batch(SCHEMA)?;
    transaction.commit()?;
    Ok(())
}

/// Refuses a file that lacks one of the two tables (an empty file, a plain
/// database of another shape). This is also the first read of page 1 on an
/// open, so a wrong key fails here as "not a database".
pub(super) fn require_tables(connection: &Connection) -> Result<(), StoreError> {
    let tables: i64 = connection.query_row(TABLE_COUNT, [], |row| row.get(0))?;
    if tables == 2 {
        Ok(())
    } else {
        Err(StoreError::RecordSetAuthentication)
    }
}

/// The scan of the open check: the name and the tag of every row, in the
/// order of the primary key. `name` has the default `BINARY` collation, so
/// that order is the byte order of the names, and the scan walks the b-tree
/// itself, with no sort step (pinned by a test on its query plan): a tree
/// whose pages were put back in another order is seen in that order.
const SCAN: &str = "SELECT name, tag FROM records ORDER BY name";

/// The structure check of the open (`SQLite` documentation, `PRAGMA
/// quick_check`), and its one answer for a file with no fault.
const QUICK_CHECK: &str = "PRAGMA quick_check";
const QUICK_CHECK_OK: &str = "ok";

/// Checks the record set at an open: the pages pass `PRAGMA quick_check`, the
/// names come in strictly increasing byte order, and the tags of every row sum
/// to the head. Reads `name` and
/// `tag` only, never a value: a value is checked against its tag when it is
/// read.
///
/// The sum alone checks which rows the file holds, not where they sit: the
/// interior page of an older copy put back over current leaves that hold the
/// same rows in another layout keeps the sum, but a lookup then goes to the
/// wrong leaf and finds no row for a name that is there. A b-tree whose scan
/// gives strictly increasing keys is a search tree, so every lookup finds its
/// row.
///
/// The page check, the head and the scan run in one `DEFERRED` read
/// transaction, so they read
/// one snapshot of the file: a commit of another handle between the two reads
/// would otherwise look like a tampered file.
pub(super) fn verify(connection: &Connection, keys: &RecordKeys) -> Result<(), StoreError> {
    let snapshot = rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Deferred)?;
    verify_snapshot(&snapshot, keys)?;
    snapshot.commit()?;
    Ok(())
}

/// The checks of [`verify`], on the snapshot of its read transaction: the
/// pages first, then the rows.
fn verify_snapshot(
    snapshot: &rusqlite::Transaction<'_>,
    keys: &RecordKeys,
) -> Result<(), StoreError> {
    check_pages(snapshot)?;
    check_rows(snapshot, keys)
}

/// The page half of the open check: `PRAGMA quick_check`, the standard
/// structure check of `SQLite`, must answer the single row `ok`.
///
/// The row checks see the rows of the file, not its free pages: a freelist
/// trunk page of an older copy put back still lists a page that a later commit
/// took into `records`, so the next write that needs a page would take that
/// live leaf and overwrite it, and an older page 1 holds an older first trunk,
/// free-page count and page count. `quick_check` walks every b-tree and the
/// freelist and refuses a page used twice or never, a free-page count that
/// does not match and a page beyond the file, so an older trunk page or page
/// 1 whose free list or page count differs from the current file is refused;
/// one that agrees with it changes nothing. It reads every page in use
/// (b-tree, overflow and freelist trunk pages), so each of them also passes
/// its `SQLCipher` HMAC at the open; a free leaf page is listed, not read, and
/// holds no row. Any other answer is
/// [`StoreError::RecordSetAuthentication`]: such a file is not the file of
/// one committed state, as for a sum that does not match, and its caller
/// handles it the same way.
fn check_pages(connection: &Connection) -> Result<(), StoreError> {
    let mut statement = connection.prepare(QUICK_CHECK)?;
    let answer = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<String>, _>>()?;
    if answer == [QUICK_CHECK_OK] {
        Ok(())
    } else {
        Err(StoreError::RecordSetAuthentication)
    }
}

/// The row half of the open check: the names in strictly increasing byte
/// order and the tags summing to the head. [`verify`] runs it inside its
/// snapshot.
fn check_rows(connection: &Connection, keys: &RecordKeys) -> Result<(), StoreError> {
    let head = read_head(connection)?;
    let mut sum = RecordSetSum::EMPTY;
    let mut previous: Option<Vec<u8>> = None;
    let mut statement = connection.prepare(SCAN)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let name = row
            .get_ref(0)?
            .as_bytes()
            .map_err(|_| StoreError::RecordSetAuthentication)?;
        if !follows(name, previous.as_deref()) {
            return Err(StoreError::RecordSetAuthentication);
        }
        previous = Some(name.to_vec());
        let tag = RecordTag::from_bytes(&row.get::<_, Vec<u8>>(1)?)
            .map_err(|_| StoreError::RecordSetAuthentication)?;
        keys.add(&mut sum, &tag)?;
    }
    if sum.ct_eq(&head.sum) {
        Ok(())
    } else {
        Err(StoreError::RecordSetAuthentication)
    }
}

/// Whether `name` may come after `previous` in the scan: strictly greater in
/// byte order, which is the `BINARY` collation of `name` (`memcmp`, then the
/// shorter first). The first name follows nothing.
fn follows(name: &[u8], previous: Option<&[u8]>) -> bool {
    previous.is_none_or(|previous| name > previous)
}

/// The head row. A missing row, a negative counter or a sum of another length
/// is [`StoreError::RecordSetAuthentication`].
pub(super) fn read_head(connection: &Connection) -> Result<Head, StoreError> {
    let head = connection
        .query_row(
            "SELECT writes, sum FROM record_set WHERE slot = 0",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?
        .ok_or(StoreError::RecordSetAuthentication)?;
    let (writes, sum) = head;
    Ok(Head {
        writes: u64::try_from(writes).map_err(|_| StoreError::RecordSetAuthentication)?,
        sum: RecordSetSum::from_bytes(&sum).map_err(|_| StoreError::RecordSetAuthentication)?,
    })
}

/// Stores `head` in the head row, in the transaction of the row change.
pub(super) fn write_head(connection: &Connection, head: &Head) -> Result<(), StoreError> {
    let updated = connection.execute(
        "UPDATE record_set SET writes = ?1, sum = ?2 WHERE slot = 0",
        (sql_integer(head.writes)?, head.sum.to_bytes()),
    )?;
    if updated == 1 {
        Ok(())
    } else {
        Err(StoreError::RecordSetAuthentication)
    }
}

/// A counter or a sequence number as an `SQLite` integer. A value above
/// `i64::MAX` cannot come from a genuine head (2^63 writes).
pub(super) fn sql_integer(number: u64) -> Result<i64, StoreError> {
    i64::try_from(number).map_err(|_| StoreError::RecordSetAuthentication)
}

#[cfg(test)]
mod free_page_tests;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod tests;
