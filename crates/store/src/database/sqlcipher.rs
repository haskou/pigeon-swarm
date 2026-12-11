// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` implementation of the record backend: every SQL statement
//! of the store, its schema and its fixed policy (spec section 3.3, ADR 0002
//! section 2.11.1, ADR 0028 section 2.1).
//!
//! Order on every connect: attached-database limit 0, memory security, key,
//! `cipher_version` check (an empty one is a plain `SQLite` and fails before
//! data is written), the policy of `policy.rs`, the tables; a page that does
//! not decrypt there is [`StoreError::KeyRefused`]. Every later statement runs
//! through `checked.rs`, which reads `cipher_status` after it: a page that
//! failed its HMAC fails the statement with
//! [`StoreError::ContainerAuthentication`]. `scan_set` runs `PRAGMA
//! quick_check`, then reads the head and the rows in the same snapshot. Rules
//! 3 to 6 of ADR 0028 section 2.1 are claims about this medium, held by the
//! policy and the page encryption under the database key.

use std::path::Path;
use std::sync::OnceLock;

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, TransactionBehavior, ffi};
use zeroize::Zeroizing;

use self::checked::Checked;
use self::policy::{MEMORY_SECURITY, apply_policy, read_pragma, set_and_check};
use super::Tables;
use super::backend::{RawHead, RawRow, RecordBackend, SetScan, TAG_LEN};
use crate::error::StoreError;

mod checked;
mod policy;

#[cfg(test)]
mod planting;
#[cfg(test)]
mod tests;

/// The page size of a store file (`cipher_page_size` of the policy) and of the
/// plain `SQLite` files of the page tests, for the tests that cut a file into
/// its pages.
#[cfg(test)]
pub(super) const PAGE_SIZE: usize = 4096;

/// The tables of a profile and the head of the empty record set. `seq` and
/// `tag` come before `value`, so they stay in the local part of a cell and
/// the open reads them without the overflow pages of the value. The head row
/// is 40 bytes on its own table page, never on an overflow page, so a spliced
/// page can only put back an older genuine head (ADR 0002 section 2.12).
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

/// The read of one row: a lookup of `name` in the primary-key b-tree.
pub(super) const READ: &str = "SELECT seq, tag, value FROM records WHERE name = ?1";

/// The read of a range of rows. `name` is the primary key with the default
/// `BINARY` collation, so both bounds compare bytes and the statement walks
/// the index between them (ADR 0011 section 2.6).
const READ_RANGE: &str =
    "SELECT name, seq, tag, value FROM records WHERE name >= ?1 AND name < ?2 ORDER BY name";

/// The removal of a range of rows, on the same bounds as [`READ_RANGE`]; a
/// `LIKE` or a `substr` would scan the table.
pub(super) const DELETE_NAME_RANGE: &str = "DELETE FROM records WHERE name >= ?1 AND name < ?2";

/// The walk of a range: every name from a lower bound on, in name order, with
/// the stored length of its value (`length()` of a blob is its byte count and
/// reads no content). One search on the primary key from the lower bound and
/// no upper bound in the statement: the caller stops the walk in code at the
/// first name outside its range. A bound in the statement (`name < ?2`) would
/// compile to a comparison of the whole row at each step, and the records table
/// keeps no rowid, so that comparison loads every overflow page of a large value
/// the range crosses (ADR 0021 section 2.6.2). A `LIKE` or a `substr` would scan
/// the table.
const NAMES_FROM: &str = "SELECT name, length(value) FROM records WHERE name >= ?1 ORDER BY name";

/// The first string after every string that starts with `prefix`: the prefix
/// with its last character replaced by the next one (a trailing largest
/// character is dropped first, and a surrogate gap is skipped). `None` when
/// every string from `prefix` on starts with it, which is only the empty prefix.
pub(super) fn prefix_end(prefix: &str) -> Option<String> {
    let mut end = prefix.to_owned();
    while let Some(last) = end.pop() {
        if let Some(next) = (u32::from(last) + 1..=u32::from(char::MAX)).find_map(char::from_u32) {
            end.push(next);
            return Some(end);
        }
    }
    None
}

/// The write of one row, replacing the row of that name.
const WRITE: &str = "INSERT INTO records (name, seq, tag, value) VALUES (?1, ?2, ?3, ?4) \
     ON CONFLICT(name) DO UPDATE SET seq = excluded.seq, tag = excluded.tag, value = excluded.value";

/// The scan of the open check: the name and the tag of every row, in the
/// order of the primary key. `name` has the default `BINARY` collation, so
/// that order is the byte order of the names, and the scan walks the b-tree
/// itself, with no sort step (pinned by a test on its query plan): a tree
/// whose pages were put back in another order is seen in that order.
pub(super) const SCAN: &str = "SELECT name, tag FROM records ORDER BY name";

/// The structure check of the open (`SQLite` documentation, `PRAGMA
/// quick_check`), and its one answer for a file with no fault.
const QUICK_CHECK: &str = "PRAGMA quick_check";
const QUICK_CHECK_OK: &str = "ok";

/// The number of databases a store connection may attach: none. `ATTACH`,
/// `VACUUM INTO` and `VACUUM` (and `sqlcipher_export`, which attaches) then fail
/// on every store connection and create no file (spec section 3.15.7). No
/// pragma changes a limit, so no SQL text can lift it.
const ATTACHED_DATABASES: i32 = 0;

/// A keyed `SQLCipher` database with the policy applied: the one product
/// backend of the store.
pub(crate) struct SqlCipherBackend {
    checked: Checked,
}

impl SqlCipherBackend {
    /// Connects to the database file at `path` with `key`, making the tables
    /// of a new profile ([`Tables::Create`]) or requiring them
    /// ([`Tables::Require`]).
    pub(super) fn connect(
        path: &Path,
        key: &DatabaseKey,
        tables: Tables,
    ) -> Result<Self, StoreError> {
        let memory_security = enable_memory_security()?;
        let connection = open_connection(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let keyed = prepare(&connection, key, tables, memory_security)
            .map(|()| Checked::new(connection))
            // The authentication check is last, so a wrong key stays
            // `KeyRefused` (mapped below).
            .and_then(|checked| checked.run(|_| Ok(())).map(|()| checked));
        match keyed {
            Ok(checked) => Ok(Self { checked }),
            // SQLCipher reports a page that does not decrypt as "not a database".
            Err(StoreError::BackendFault(Some(ffi::SQLITE_NOTADB))) => Err(StoreError::KeyRefused),
            Err(error) => Err(error),
        }
    }

    /// The value of `pragma` as text, for the policy checks of the tests.
    #[cfg(test)]
    pub(super) fn pragma(&self, pragma: &'static str) -> Result<String, StoreError> {
        self.checked
            .run(|connection| read_pragma(connection, pragma))
    }

    /// The keyed connection with no check, for the tests that plant pages and
    /// rows below the backend.
    #[cfg(test)]
    pub(super) const fn connection(&self) -> &Connection {
        self.checked.connection()
    }
}

/// The steps of a connect before the first checked statement: memory
/// security, the key, the cipher check, the policy and the tables.
fn prepare(
    connection: &Connection,
    key: &DatabaseKey,
    tables: Tables,
    memory_security: MemorySecurityOn,
) -> Result<(), StoreError> {
    check_memory_security(connection)?;
    apply_key(connection, key, memory_security)?;
    // A failing read of the version is reported as itself, not hidden.
    require_cipher(&read_pragma(connection, "cipher_version")?)?;
    apply_policy(connection)?;
    // Making or requiring the tables reads page 1 at the latest: a wrong key
    // fails here if no pragma above touched the file.
    match tables {
        Tables::Create => create_tables(connection),
        Tables::Require => require_tables(connection),
    }
}

impl RecordBackend for SqlCipherBackend {
    fn read_row(&self, name: &str) -> Result<Option<RawRow>, StoreError> {
        self.checked
            .run(|connection| {
                connection
                    .query_row(READ, [name], |row| {
                        let value = Zeroizing::new(row.get::<_, Vec<u8>>(2)?);
                        Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?, value))
                    })
                    .optional()
                    .map_err(StoreError::from)
            })?
            .map(|(seq, tag, value)| raw_row(seq, &tag, value))
            .transpose()
    }

    fn rows_in_range(&self, first: &str, end: &str) -> Result<Vec<(String, RawRow)>, StoreError> {
        self.checked
            .run(|connection| {
                let mut statement = connection.prepare(READ_RANGE)?;
                let rows = statement
                    .query_map([first, end], |row| {
                        let value = Zeroizing::new(row.get::<_, Vec<u8>>(3)?);
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                            value,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })?
            .into_iter()
            .map(|(name, seq, tag, value)| Ok((name, raw_row(seq, &tag, value)?)))
            .collect()
    }

    fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, StoreError> {
        self.checked.run(|connection| {
            let mut sum = 0_u64;
            walk_names(connection, first, |name, length| {
                // Byte order of the text, as the `BINARY` collation of the key.
                if name >= end {
                    return Ok(Walk::Stop);
                }
                sum = sum
                    .checked_add(length)
                    .ok_or(StoreError::RecordSetAuthentication)?;
                Ok(Walk::Continue)
            })?;
            Ok(sum)
        })
    }

    fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.checked.run(|connection| {
            let mut names = Vec::new();
            walk_names(connection, prefix, |name, _length| {
                if !name.starts_with(prefix) {
                    return Ok(Walk::Stop);
                }
                names.push(name.to_owned());
                Ok(Walk::Continue)
            })?;
            Ok(names)
        })
    }

    fn scan_set(&self) -> Result<SetScan, StoreError> {
        self.checked.run(scan_snapshot)
    }

    fn read_head(&self) -> Result<RawHead, StoreError> {
        self.checked.run(read_head)
    }

    fn write_row(&self, name: &str, row: &RawRow) -> Result<(), StoreError> {
        let seq = sql_integer(row.seq)?;
        self.checked.run(|connection| {
            connection.execute(WRITE, (name, seq, row.tag.as_slice(), row.value.as_slice()))?;
            Ok(())
        })
    }

    fn remove_row(&self, name: &str) -> Result<bool, StoreError> {
        self.checked.run(|connection| {
            let removed = connection.execute("DELETE FROM records WHERE name = ?1", [name])?;
            Ok(removed > 0)
        })
    }

    fn remove_range(&self, first: &str, end: &str) -> Result<usize, StoreError> {
        self.checked
            .run(|connection| Ok(connection.execute(DELETE_NAME_RANGE, [first, end])?))
    }

    fn write_head(&self, head: &RawHead) -> Result<(), StoreError> {
        let writes = sql_integer(head.writes)?;
        self.checked.run(|connection| {
            let updated = connection.execute(
                "UPDATE record_set SET writes = ?1, sum = ?2 WHERE slot = 0",
                (writes, head.sum.as_slice()),
            )?;
            if updated == 1 {
                Ok(())
            } else {
                Err(StoreError::RecordSetAuthentication)
            }
        })
    }

    fn begin(&self) -> Result<(), StoreError> {
        // `IMMEDIATE` takes the write lock at once, so a second handle waits
        // for the busy timeout instead of failing at its first write.
        self.checked
            .run(|connection| Ok(connection.execute_batch("BEGIN IMMEDIATE")?))
    }

    fn commit(&self) -> Result<(), StoreError> {
        // Before the commit, so a page that failed inside the transaction is
        // rolled back with it; after it, because the commit reads pages too.
        self.checked.run(|_| Ok(()))?;
        self.checked
            .run(|connection| Ok(connection.execute_batch("COMMIT")?))
    }

    fn rollback(&self) -> Result<(), StoreError> {
        self.checked.run(|connection| {
            if connection.is_autocommit() {
                Ok(())
            } else {
                Ok(connection.execute_batch("ROLLBACK")?)
            }
        })
    }
}

/// What a visitor of [`walk_names`] asks for next.
enum Walk {
    Continue,
    Stop,
}

/// Steps [`NAMES_FROM`] from `first` and gives `visit` each name and the length
/// of its value, until `visit` answers [`Walk::Stop`]. A negative length is not
/// a length the store wrote: [`StoreError::RecordSetAuthentication`].
fn walk_names(
    connection: &Connection,
    first: &str,
    mut visit: impl FnMut(&str, u64) -> Result<Walk, StoreError>,
) -> Result<(), StoreError> {
    let mut statement = connection.prepare(NAMES_FROM)?;
    let mut rows = statement.query([first])?;
    while let Some(row) = rows.next()? {
        let name = row.get::<_, String>(0)?;
        let length = u64::try_from(row.get::<_, i64>(1)?)
            .map_err(|_| StoreError::RecordSetAuthentication)?;
        match visit(&name, length)? {
            Walk::Continue => {}
            Walk::Stop => break,
        }
    }
    Ok(())
}

/// A row as read: a sequence number that is not a `u64` or a tag of another
/// width is not a row the store wrote.
fn raw_row(seq: i64, tag: &[u8], value: Zeroizing<Vec<u8>>) -> Result<RawRow, StoreError> {
    Ok(RawRow {
        seq: u64::try_from(seq).map_err(|_| StoreError::RecordAuthentication)?,
        tag: <[u8; TAG_LEN]>::try_from(tag).map_err(|_| StoreError::RecordAuthentication)?,
        value,
    })
}

/// Makes the tables and the head of the empty set in one transaction, on the
/// new, empty file of a profile.
fn create_tables(connection: &Connection) -> Result<(), StoreError> {
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    transaction.execute_batch(SCHEMA)?;
    transaction.commit()?;
    Ok(())
}

/// Refuses a file that lacks one of the two tables (an empty file, a plain
/// database of another shape). This is also the first read of page 1 on an
/// open, so a wrong key fails here as "not a database".
fn require_tables(connection: &Connection) -> Result<(), StoreError> {
    let tables: i64 = connection.query_row(TABLE_COUNT, [], |row| row.get(0))?;
    if tables == 2 {
        Ok(())
    } else {
        Err(StoreError::RecordSetAuthentication)
    }
}

/// The scan of the open check on `connection`: the pages first, then the head
/// and the rows, in one `DEFERRED` read transaction, so they read one snapshot
/// of the file: a commit of another handle between the reads would otherwise
/// look like a tampered file.
pub(super) fn scan_snapshot(connection: &Connection) -> Result<SetScan, StoreError> {
    let snapshot = rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Deferred)?;
    check_pages(&snapshot)?;
    let scan = scan_rows(&snapshot)?;
    snapshot.commit()?;
    Ok(scan)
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

/// The row half of the scan: the head, then the name and the tag of every row
/// in the order of the primary key, never a value. A name that is not text
/// and a tag of another width are [`StoreError::RecordSetAuthentication`].
pub(super) fn scan_rows(connection: &Connection) -> Result<SetScan, StoreError> {
    let head = read_head(connection)?;
    let mut rows = Vec::new();
    let mut statement = connection.prepare(SCAN)?;
    let mut cursor = statement.query([])?;
    while let Some(row) = cursor.next()? {
        let name = row
            .get_ref(0)?
            .as_bytes()
            .map_err(|_| StoreError::RecordSetAuthentication)?
            .to_vec();
        let tag = <[u8; TAG_LEN]>::try_from(row.get::<_, Vec<u8>>(1)?.as_slice())
            .map_err(|_| StoreError::RecordSetAuthentication)?;
        rows.push((name, tag));
    }
    Ok(SetScan { head, rows })
}

/// The head row. A missing row, a negative counter or a sum of another length
/// is [`StoreError::RecordSetAuthentication`].
pub(super) fn read_head(connection: &Connection) -> Result<RawHead, StoreError> {
    let (writes, sum) = connection
        .query_row(
            "SELECT writes, sum FROM record_set WHERE slot = 0",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?
        .ok_or(StoreError::RecordSetAuthentication)?;
    Ok(RawHead {
        writes: u64::try_from(writes).map_err(|_| StoreError::RecordSetAuthentication)?,
        sum: <[u8; TAG_LEN]>::try_from(sum.as_slice())
            .map_err(|_| StoreError::RecordSetAuthentication)?,
    })
}

/// A counter or a sequence number as an `SQLite` integer. A value above
/// `i64::MAX` cannot come from a genuine head (2^63 writes).
fn sql_integer(number: u64) -> Result<i64, StoreError> {
    i64::try_from(number).map_err(|_| StoreError::RecordSetAuthentication)
}

/// The one opener of the store: opens the database file at `path` with
/// `flags` (read-write, never with create; its callers pass
/// `SQLITE_OPEN_READ_WRITE`) and sets its limit of attached databases before
/// any SQL text runs on it (spec section 3.15.7). Every connection of the
/// backend comes from here.
pub(super) fn open_connection(path: &Path, flags: OpenFlags) -> Result<Connection, StoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the one opener of the store's database, read-write and never with create"
    )]
    let connection =
        Connection::open_with_flags(path, flags.union(OpenFlags::SQLITE_OPEN_NO_MUTEX))?;
    refuse_attached_databases(&connection)?;
    Ok(connection)
}

/// A connection to a new in-memory database with the same limit of attached
/// databases as [`open_connection`], set before any SQL text: an in-memory
/// connection could otherwise attach a file. The throwaway connection of
/// [`enable_memory_security`] comes from here.
pub(super) fn open_memory_connection() -> Result<Connection, StoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the one in-memory opener of the store, which sets the limit before any SQL"
    )]
    let connection = Connection::open_in_memory()?;
    refuse_attached_databases(&connection)?;
    Ok(connection)
}

/// Sets the limit of attached databases of `connection` to
/// [`ATTACHED_DATABASES`]; the first step on every connection, before any SQL
/// text. An error fails the connect.
fn refuse_attached_databases(connection: &Connection) -> Result<(), StoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the one limit call of the store, which closes every SQL route to a file"
    )]
    let _previous = connection.set_limit(Limit::SQLITE_LIMIT_ATTACHED, ATTACHED_DATABASES)?;
    Ok(())
}

/// Proof that `SQLCipher`'s process-wide memory security is on; the key step
/// takes one, so no key reaches `SQLCipher` before it.
#[derive(Debug, Clone, Copy)]
struct MemorySecurityOn(());

/// Switches `cipher_memory_security` on once per process, on a throwaway
/// in-memory connection that never holds a key, and reads it back.
fn enable_memory_security() -> Result<MemorySecurityOn, StoreError> {
    static ENABLED: OnceLock<Result<(), StoreError>> = OnceLock::new();
    let enabled = ENABLED.get_or_init(|| {
        let throwaway = open_memory_connection()?;
        set_and_check(&throwaway, &MEMORY_SECURITY)
    });
    (*enabled).map(|()| MemorySecurityOn(()))
}

/// The setting is global, so a new connection must already read it as on.
fn check_memory_security(connection: &Connection) -> Result<(), StoreError> {
    set_and_check(connection, &MEMORY_SECURITY)
}

/// The key statement; only after memory security is on.
fn apply_key(
    connection: &Connection,
    key: &DatabaseKey,
    _memory_security: MemorySecurityOn,
) -> Result<(), StoreError> {
    key.with_sqlcipher_key_statement(|statement| {
        connection
            .execute_batch(statement)
            .map_err(StoreError::from)
    })
}

/// A non-empty `cipher_version` is a library with encryption; an empty one is
/// a plain `SQLite`, refused with [`StoreError::NoEncryption`].
fn require_cipher(cipher_version: &str) -> Result<(), StoreError> {
    if cipher_version.is_empty() {
        Err(StoreError::NoEncryption)
    } else {
        Ok(())
    }
}
