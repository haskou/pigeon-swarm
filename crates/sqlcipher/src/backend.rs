// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` implementation of the record backend: every SQL statement
//! of the store, its schema and its fixed policy (spec section 3.3, ADR 0002
//! sections 2.11.1 and 2.12, ADR 0028 section 2.1).
//!
//! Order on every connect: attached-database limit 0, memory security, key,
//! `cipher_version` check (an empty one is a plain `SQLite` and fails before
//! data is written), the policy of `policy.rs`, the tables; a page that does
//! not decrypt there is [`BackendError::KeyRefused`]. Every later statement
//! runs through `checked.rs`, whose `cipher_status` read turns a page that
//! failed its HMAC into [`BackendError::ContainerAuthentication`]. Rules 3 to 6
//! of ADR 0028 section 2.1 are held by the policy and the page encryption
//! under the database key.

use std::path::Path;
use std::sync::OnceLock;

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, ffi};
use zeroize::Zeroizing;

use crate::checked::Checked;
use crate::error::{BackendError, Failure};
use crate::limited::LimitedConnection;
use crate::policy::{MEMORY_SECURITY, apply_policy, read_pragma, set_and_check};
use crate::rows::{RawHead, RawRow, SetScan, TAG_LEN};

#[cfg(test)]
mod tests;

/// The hooks of the tests that need the private connection: a pragma through
/// the check, and the keyed connection with no check. The module name is the
/// marker `tools/dev/product-artifact-check.sh` searches the product for.
#[cfg(any(test, feature = "test-support"))]
mod test_hooks {
    use rusqlite::Connection;

    use super::SqlCipherBackend;
    use crate::error::BackendError;
    use crate::policy::read_pragma;

    impl SqlCipherBackend {
        /// The value of `pragma` as text, read through the authentication
        /// check.
        ///
        /// # Errors
        ///
        /// The classes of every operation.
        pub fn pragma_for_a_test(&self, pragma: &'static str) -> Result<String, BackendError> {
            Ok(self
                .checked
                .run(|connection| read_pragma(connection, pragma))?)
        }

        /// The keyed connection with no check, for the tests that plant pages
        /// and rows below the backend.
        pub(crate) const fn below_the_check(&self) -> &Connection {
            self.checked.connection()
        }
    }
}

/// The tables of a profile and the head of the empty record set (ADR 0002
/// section 2.12, Layout). `seq` and `tag` come before `value`, so the open
/// reads them without the overflow pages of the value; the 40-byte head row is
/// never on an overflow page, so a spliced page can only put back an older
/// genuine head.
pub(crate) const SCHEMA: &str = "\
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
pub(crate) const READ: &str = "SELECT seq, tag, value FROM records WHERE name = ?1";

/// The read of a range of rows. `name` is the primary key with the default
/// `BINARY` collation, so both bounds compare bytes and the statement walks
/// the index between them (ADR 0011 section 2.6).
const READ_RANGE: &str =
    "SELECT name, seq, tag, value FROM records WHERE name >= ?1 AND name < ?2 ORDER BY name";

/// The removal of one row.
const DELETE_NAME: &str = "DELETE FROM records WHERE name = ?1";

/// The removal of a range of rows, on the same bounds as [`READ_RANGE`]; a
/// `LIKE` or a `substr` would scan the table.
pub(crate) const DELETE_NAME_RANGE: &str = "DELETE FROM records WHERE name >= ?1 AND name < ?2";

/// The walk of a range: every name from a lower bound on, in name order, with
/// the stored length of its value (`length()` reads no content). The caller
/// stops in code at the first name outside its range: a bound in the statement
/// would load every overflow page of a large value the range crosses, and a
/// `LIKE` or a `substr` would scan the table (ADR 0021 section 2.6.2).
const NAMES_FROM: &str = "SELECT name, length(value) FROM records WHERE name >= ?1 ORDER BY name";

/// The write of one row, replacing the row of that name.
const WRITE: &str = "INSERT INTO records (name, seq, tag, value) VALUES (?1, ?2, ?3, ?4) \
     ON CONFLICT(name) DO UPDATE SET seq = excluded.seq, tag = excluded.tag, value = excluded.value";

/// The read of the head row.
const READ_HEAD: &str = "SELECT writes, sum FROM record_set WHERE slot = 0";

/// The replacement of the head row; it changes one row when the head is there.
const WRITE_HEAD: &str = "UPDATE record_set SET writes = ?1, sum = ?2 WHERE slot = 0";

/// The start of the one write transaction: `IMMEDIATE` takes the write lock at
/// once, so a second handle waits for the busy timeout instead of failing at
/// its first write.
const BEGIN_WRITE: &str = "BEGIN IMMEDIATE";

/// The end of the transaction, stored or dropped.
const COMMIT: &str = "COMMIT";
const ROLLBACK: &str = "ROLLBACK";

/// The scan of the open check: the name and the tag of every row, in the
/// order of the primary key. `name` has the default `BINARY` collation, so
/// that order is the byte order of the names, and the scan walks the b-tree
/// itself, with no sort step (pinned by a test on its query plan): a tree
/// whose pages were put back in another order is seen in that order.
pub(crate) const SCAN: &str = "SELECT name, tag FROM records ORDER BY name";

/// The structure check of the open (`SQLite` documentation, `PRAGMA
/// quick_check`), and its one answer for a file with no fault.
const QUICK_CHECK: &str = "PRAGMA quick_check";
const QUICK_CHECK_OK: &str = "ok";

/// What a connect does with the tables: a new profile makes them and the head
/// of the empty set, an existing one requires them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tables {
    /// A new, empty store of a new profile.
    Create,
    /// The store of an existing profile.
    Require,
}

/// A keyed `SQLCipher` database with the policy applied: the one product
/// backend of the store. No `Clone`, `Default`, `Debug` or conversion from a
/// driver connection: [`SqlCipherBackend::connect`] is the one way to it.
pub struct SqlCipherBackend {
    checked: Checked,
}

impl SqlCipherBackend {
    /// Connects to the database file at `path` with `key`, making the tables
    /// of a new profile ([`Tables::Create`]) or requiring them
    /// ([`Tables::Require`]).
    ///
    /// # Errors
    ///
    /// [`BackendError::KeyRefused`] when a page does not decrypt with `key`,
    /// [`BackendError::NoEncryption`], [`BackendError::PolicyNotApplied`],
    /// [`BackendError::SetNotRepresentable`] for a file without the tables,
    /// [`BackendError::ContainerAuthentication`], and a fault of the driver.
    pub fn connect(path: &Path, key: &DatabaseKey, tables: Tables) -> Result<Self, BackendError> {
        Ok(Self::connect_checked(path, key, tables)?)
    }

    fn connect_checked(path: &Path, key: &DatabaseKey, tables: Tables) -> Result<Self, Failure> {
        let memory_security = enable_memory_security()?;
        let connection = LimitedConnection::open_read_write(path)?;
        let keyed = prepare(connection.connection(), key, tables, memory_security)
            .map(|()| Checked::new(connection))
            // The authentication check is last, so a wrong key stays
            // `KeyRefused` (mapped below).
            .and_then(|checked| checked.run(|_| Ok(())).map(|()| checked));
        match keyed {
            Ok(checked) => Ok(Self { checked }),
            // SQLCipher reports a page that does not decrypt as "not a database".
            Err(Failure(BackendError::Fault(Some(ffi::SQLITE_NOTADB)))) => {
                Err(BackendError::KeyRefused.into())
            }
            Err(error) => Err(error),
        }
    }
}

/// The steps of a connect before the first checked statement: memory
/// security, the key, the cipher check, the policy and the tables.
fn prepare(
    connection: &Connection,
    key: &DatabaseKey,
    tables: Tables,
    memory_security: MemorySecurityOn,
) -> Result<(), Failure> {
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

/// The operations of the record backend of `pigeon-store` (ADR 0028 section
/// 2.1, the table of the thirteen operations); every statement runs through
/// the one authentication check of `checked.rs`. Each operation also answers
/// [`BackendError::ContainerAuthentication`] for a page that failed its HMAC
/// and [`BackendError::Fault`] for any other failure of the driver.
impl SqlCipherBackend {
    /// The row `name`, or `None`.
    ///
    /// # Errors
    ///
    /// [`BackendError::RowNotRepresentable`] for a stored row it cannot represent.
    pub fn read_row(&self, name: &str) -> Result<Option<RawRow>, BackendError> {
        Ok(self
            .checked
            .run(|connection| {
                connection
                    .query_row(READ, [name], |row| {
                        let value = Zeroizing::new(row.get::<_, Vec<u8>>(2)?);
                        Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?, value))
                    })
                    .optional()
                    .map_err(Failure::from)
            })?
            .map(|(seq, tag, value)| raw_row(seq, &tag, value))
            .transpose()?)
    }

    /// The rows with `first <= name < end`, in byte order of the name, as a
    /// range on the key.
    ///
    /// # Errors
    ///
    /// [`BackendError::RowNotRepresentable`] for a stored row it cannot represent.
    pub fn rows_in_range(
        &self,
        first: &str,
        end: &str,
    ) -> Result<Vec<(String, RawRow)>, BackendError> {
        Ok(self
            .checked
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
            .collect::<Result<_, Failure>>()?)
    }

    /// The sum of the value lengths, in bytes, of the rows with
    /// `first <= name < end`, read from the stored length of each value.
    ///
    /// # Errors
    ///
    /// [`BackendError::SetNotRepresentable`] for a length that is not a
    /// `u64` or a sum that overflows.
    pub fn sum_value_lengths(&self, first: &str, end: &str) -> Result<u64, BackendError> {
        Ok(self.checked.run(|connection| {
            let mut sum = 0_u64;
            walk_names(connection, first, |name, length| {
                // Byte order of the text, as the `BINARY` collation of the key.
                if name >= end {
                    return Ok(Walk::Stop);
                }
                sum = sum
                    .checked_add(length)
                    .ok_or(BackendError::SetNotRepresentable)?;
                Ok(Walk::Continue)
            })?;
            Ok(sum)
        })?)
    }

    /// The names that start with `prefix`, in byte order. Names only.
    ///
    /// # Errors
    ///
    /// [`BackendError::SetNotRepresentable`] for a stored length that is
    /// not a `u64`.
    pub fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        Ok(self.checked.run(|connection| {
            let mut names = Vec::new();
            walk_names(connection, prefix, |name, _length| {
                if !name.starts_with(prefix) {
                    return Ok(Walk::Stop);
                }
                names.push(name.to_owned());
                Ok(Walk::Continue)
            })?;
            Ok(names)
        })?)
    }

    /// The head and the `(name, tag)` of every row, from one snapshot, after
    /// `PRAGMA quick_check`.
    ///
    /// # Errors
    ///
    /// [`BackendError::SetNotRepresentable`] for pages that fail the check,
    /// a head or a row it cannot represent.
    pub fn scan_set(&self) -> Result<SetScan, BackendError> {
        Ok(self.checked.run(scan_snapshot)?)
    }

    /// The head.
    ///
    /// # Errors
    ///
    /// [`BackendError::SetNotRepresentable`] for a missing head or one it
    /// cannot represent.
    pub fn read_head(&self) -> Result<RawHead, BackendError> {
        Ok(self.checked.run(read_head)?)
    }

    /// Stores `row` under `name`, replacing a row that is there.
    ///
    /// # Errors
    ///
    /// [`BackendError::SetNotRepresentable`] for a sequence number above
    /// `i64::MAX`.
    pub fn write_row(&self, name: &str, row: &RawRow) -> Result<(), BackendError> {
        let seq = sql_integer(row.seq)?;
        Ok(self.checked.run(|connection| {
            connection.execute(WRITE, (name, seq, row.tag.as_slice(), row.value.as_slice()))?;
            Ok(())
        })?)
    }

    /// Removes the row `name`; `true` when it was there.
    ///
    /// # Errors
    ///
    /// The classes of every operation.
    pub fn remove_row(&self, name: &str) -> Result<bool, BackendError> {
        Ok(self.checked.run(|connection| {
            let removed = connection.execute(DELETE_NAME, [name])?;
            Ok(removed > 0)
        })?)
    }

    /// Removes every row with `first <= name < end`; returns how many.
    ///
    /// # Errors
    ///
    /// The classes of every operation.
    pub fn remove_range(&self, first: &str, end: &str) -> Result<usize, BackendError> {
        Ok(self
            .checked
            .run(|connection| Ok(connection.execute(DELETE_NAME_RANGE, [first, end])?))?)
    }

    /// Replaces the head.
    ///
    /// # Errors
    ///
    /// [`BackendError::SetNotRepresentable`] for a counter above `i64::MAX`
    /// or a store without its head.
    pub fn write_head(&self, head: &RawHead) -> Result<(), BackendError> {
        let writes = sql_integer(head.writes)?;
        Ok(self.checked.run(|connection| {
            let updated = connection.execute(WRITE_HEAD, (writes, head.sum.as_slice()))?;
            if updated == 1 {
                Ok(())
            } else {
                Err(BackendError::SetNotRepresentable.into())
            }
        })?)
    }

    /// Opens the one write transaction and takes the write lock at once.
    ///
    /// # Errors
    ///
    /// A fault when another writer holds the lock past the busy timeout.
    pub fn begin(&self) -> Result<(), BackendError> {
        Ok(self
            .checked
            .run(|connection| Ok(connection.execute_batch(BEGIN_WRITE)?))?)
    }

    /// Ends the transaction: its rows and head are stored together, or none.
    ///
    /// # Errors
    ///
    /// The classes of every operation; nothing of the transaction is stored then.
    pub fn commit(&self) -> Result<(), BackendError> {
        // Before the commit, so a page that failed inside the transaction is
        // rolled back with it; after it, because the commit reads pages too.
        self.checked.run(|_| Ok(()))?;
        Ok(self
            .checked
            .run(|connection| Ok(connection.execute_batch(COMMIT)?))?)
    }

    /// Drops every write of the transaction; outside one it does nothing.
    ///
    /// # Errors
    ///
    /// The classes of every operation.
    pub fn rollback(&self) -> Result<(), BackendError> {
        Ok(self.checked.run(|connection| {
            if connection.is_autocommit() {
                Ok(())
            } else {
                Ok(connection.execute_batch(ROLLBACK)?)
            }
        })?)
    }
}

/// What a visitor of [`walk_names`] asks for next.
enum Walk {
    Continue,
    Stop,
}

/// Steps [`NAMES_FROM`] from `first` and gives `visit` each name and the length
/// of its value, until `visit` answers [`Walk::Stop`]. A negative length is not
/// a length the store wrote: [`BackendError::SetNotRepresentable`].
fn walk_names(
    connection: &Connection,
    first: &str,
    mut visit: impl FnMut(&str, u64) -> Result<Walk, Failure>,
) -> Result<(), Failure> {
    let mut statement = connection.prepare(NAMES_FROM)?;
    let mut rows = statement.query([first])?;
    while let Some(row) = rows.next()? {
        let name = row.get::<_, String>(0)?;
        let length =
            u64::try_from(row.get::<_, i64>(1)?).map_err(|_| BackendError::SetNotRepresentable)?;
        match visit(&name, length)? {
            Walk::Continue => {}
            Walk::Stop => break,
        }
    }
    Ok(())
}

/// A row as read: a sequence number that is not a `u64` or a tag of another
/// width is not a row the store wrote.
fn raw_row(seq: i64, tag: &[u8], value: Zeroizing<Vec<u8>>) -> Result<RawRow, Failure> {
    Ok(RawRow {
        seq: u64::try_from(seq).map_err(|_| BackendError::RowNotRepresentable)?,
        tag: <[u8; TAG_LEN]>::try_from(tag).map_err(|_| BackendError::RowNotRepresentable)?,
        value,
    })
}

/// Makes the tables and the head of the empty set in one transaction, on the
/// new, empty file of a profile.
fn create_tables(connection: &Connection) -> Result<(), Failure> {
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    transaction.execute_batch(SCHEMA)?;
    transaction.commit()?;
    Ok(())
}

/// Refuses a file that lacks one of the two tables (an empty file, a plain
/// database of another shape). This is also the first read of page 1 on an
/// open, so a wrong key fails here as "not a database".
fn require_tables(connection: &Connection) -> Result<(), Failure> {
    let tables: i64 = connection.query_row(TABLE_COUNT, [], |row| row.get(0))?;
    if tables == 2 {
        Ok(())
    } else {
        Err(BackendError::SetNotRepresentable.into())
    }
}

/// The scan of the open check on `connection`: the pages first, then the head
/// and the rows, in one `DEFERRED` read transaction, so they read one snapshot
/// of the file: a commit of another handle between the reads would otherwise
/// look like a tampered file.
pub(crate) fn scan_snapshot(connection: &Connection) -> Result<SetScan, Failure> {
    let snapshot = rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Deferred)?;
    check_pages(&snapshot)?;
    let scan = scan_rows(&snapshot)?;
    snapshot.commit()?;
    Ok(scan)
}

/// The page half of the open check: `PRAGMA quick_check`, the standard
/// structure check of `SQLite`, must answer the single row `ok`; any other
/// answer is [`BackendError::SetNotRepresentable`]. It refuses an older
/// freelist trunk page or page 1 put back, which the row checks cannot see, and
/// reads every page in use through its HMAC (ADR 0002 section 2.12, item 3).
fn check_pages(connection: &Connection) -> Result<(), Failure> {
    let mut statement = connection.prepare(QUICK_CHECK)?;
    let answer = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<String>, _>>()?;
    if answer == [QUICK_CHECK_OK] {
        Ok(())
    } else {
        Err(BackendError::SetNotRepresentable.into())
    }
}

/// The row half of the scan: the head, then the name and the tag of every row
/// in the order of the primary key, never a value. A name that is not text
/// and a tag of another width are [`BackendError::SetNotRepresentable`].
pub(crate) fn scan_rows(connection: &Connection) -> Result<SetScan, Failure> {
    let head = read_head(connection)?;
    let mut rows = Vec::new();
    let mut statement = connection.prepare(SCAN)?;
    let mut cursor = statement.query([])?;
    while let Some(row) = cursor.next()? {
        let name = row
            .get_ref(0)?
            .as_bytes()
            .map_err(|_| BackendError::SetNotRepresentable)?
            .to_vec();
        let tag = <[u8; TAG_LEN]>::try_from(row.get::<_, Vec<u8>>(1)?.as_slice())
            .map_err(|_| BackendError::SetNotRepresentable)?;
        rows.push((name, tag));
    }
    Ok(SetScan { head, rows })
}

/// The head row. A missing row, a negative counter or a sum of another length
/// is [`BackendError::SetNotRepresentable`].
pub(crate) fn read_head(connection: &Connection) -> Result<RawHead, Failure> {
    let (writes, sum) = connection
        .query_row(READ_HEAD, [], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .optional()?
        .ok_or(BackendError::SetNotRepresentable)?;
    Ok(RawHead {
        writes: u64::try_from(writes).map_err(|_| BackendError::SetNotRepresentable)?,
        sum: <[u8; TAG_LEN]>::try_from(sum.as_slice())
            .map_err(|_| BackendError::SetNotRepresentable)?,
    })
}

/// A counter or a sequence number as an `SQLite` integer. A value above
/// `i64::MAX` cannot come from a genuine head (2^63 writes).
fn sql_integer(number: u64) -> Result<i64, Failure> {
    i64::try_from(number).map_err(|_| BackendError::SetNotRepresentable.into())
}

/// Proof that `SQLCipher`'s process-wide memory security is on; the key step
/// takes one, so no key reaches `SQLCipher` before it.
#[derive(Debug, Clone, Copy)]
struct MemorySecurityOn(());

/// Switches `cipher_memory_security` on once per process, on a throwaway
/// in-memory connection that never holds a key, and reads it back.
fn enable_memory_security() -> Result<MemorySecurityOn, Failure> {
    static ENABLED: OnceLock<Result<(), BackendError>> = OnceLock::new();
    let enabled = ENABLED.get_or_init(|| {
        let throwaway = LimitedConnection::open_in_memory().map_err(|Failure(error)| error)?;
        set_and_check(throwaway.connection(), &MEMORY_SECURITY).map_err(|Failure(error)| error)
    });
    Ok((*enabled).map(|()| MemorySecurityOn(()))?)
}

/// The setting is global, so a new connection must already read it as on.
fn check_memory_security(connection: &Connection) -> Result<(), Failure> {
    set_and_check(connection, &MEMORY_SECURITY)
}

/// The key statement; only after memory security is on.
fn apply_key(
    connection: &Connection,
    key: &DatabaseKey,
    _memory_security: MemorySecurityOn,
) -> Result<(), Failure> {
    key.with_sqlcipher_key_statement(|statement| {
        connection.execute_batch(statement).map_err(Failure::from)
    })
}

/// A non-empty `cipher_version` is a library with encryption; an empty one is
/// a plain `SQLite`, refused with [`BackendError::NoEncryption`].
fn require_cipher(cipher_version: &str) -> Result<(), Failure> {
    if cipher_version.is_empty() {
        Err(BackendError::NoEncryption.into())
    } else {
        Ok(())
    }
}
