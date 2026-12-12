// SPDX-License-Identifier: AGPL-3.0-only
//! The planting hooks of the tests of `pigeon-store`, behind the
//! `test-support` feature (enabled by the `[dev-dependencies]` of
//! `pigeon-store`; `tools/dev/product-artifact-check.sh` keeps them out of
//! every product binary) and in the unit tests of this crate, which test
//! them. The tests plant rows, heads and pages below the store and read
//! pragmas through them. No hook takes or returns an item of the `SQLite`
//! driver, and every connection still comes from the openers of module
//! `limited`, with the limit of attached databases at 0.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use rusqlite::types::{Value, ValueRef};
use rusqlite::{Connection, params_from_iter};

use crate::backend::{SqlCipherBackend, Tables};
use crate::error::{BackendError, Failure, fault};
use crate::limited::LimitedConnection;

/// The page size of a store file (`cipher_page_size` of the policy) and of the
/// plain `SQLite` files of the page tests, for the tests that cut a file into
/// its pages.
pub const PAGE_SIZE: usize = 4096;

/// The file name of the copy [`failed_copy_for_a_test`] writes beside the
/// database.
const FAILED_COPY_FILE: &str = "failed.db";

/// The root page of the table `records`.
const ROOT_OF_RECORDS: &str = "SELECT rootpage FROM sqlite_schema WHERE name = 'records'";

/// A value of a test statement or of a row it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestValue {
    /// `NULL`.
    Null,
    /// An integer.
    Integer(i64),
    /// A text.
    Text(String),
    /// A blob.
    Blob(Vec<u8>),
}

impl TestValue {
    fn to_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Integer(number) => Value::Integer(*number),
            Self::Text(text) => Value::Text(text.clone()),
            Self::Blob(bytes) => Value::Blob(bytes.clone()),
        }
    }

    fn of(value: ValueRef<'_>) -> Self {
        match value {
            ValueRef::Integer(number) => Self::Integer(number),
            ValueRef::Text(text) => Self::Text(String::from_utf8_lossy(text).into_owned()),
            ValueRef::Blob(bytes) => Self::Blob(bytes.to_vec()),
            // A real is no value the store writes; the tests never read one.
            ValueRef::Null | ValueRef::Real(_) => Self::Null,
        }
    }
}

/// Runs `statement` with `values` on `connection`, with no check: the number
/// of rows it changed.
fn execute(
    connection: &Connection,
    statement: &str,
    values: &[TestValue],
) -> Result<usize, Failure> {
    Ok(connection.execute(
        statement,
        params_from_iter(values.iter().map(TestValue::to_value)),
    )?)
}

/// Runs `statement` with `values` on `connection`, with no check: every row
/// it reads, each column as a [`TestValue`].
fn query(
    connection: &Connection,
    statement: &str,
    values: &[TestValue],
) -> Result<Vec<Vec<TestValue>>, Failure> {
    let mut prepared = connection.prepare(statement)?;
    let width = prepared.column_count();
    let mut rows = prepared.query(params_from_iter(values.iter().map(TestValue::to_value)))?;
    let mut read = Vec::new();
    while let Some(row) = rows.next()? {
        let mut columns = Vec::with_capacity(width);
        for index in 0..width {
            columns.push(TestValue::of(row.get_ref(index)?));
        }
        read.push(columns);
    }
    Ok(read)
}

impl SqlCipherBackend {
    /// Runs `statement` on the keyed connection with no authentication check.
    ///
    /// # Errors
    ///
    /// A fault of the driver.
    pub fn execute_for_a_test(
        &self,
        statement: &str,
        values: &[TestValue],
    ) -> Result<usize, BackendError> {
        Ok(execute(self.below_the_check(), statement, values)?)
    }

    /// Reads `statement` on the keyed connection with no authentication check.
    ///
    /// # Errors
    ///
    /// A fault of the driver.
    pub fn query_for_a_test(
        &self,
        statement: &str,
        values: &[TestValue],
    ) -> Result<Vec<Vec<TestValue>>, BackendError> {
        Ok(query(self.below_the_check(), statement, values)?)
    }

    /// Sets how long a statement waits for the lock of another handle.
    ///
    /// # Errors
    ///
    /// A fault of the driver.
    pub fn set_busy_timeout_for_a_test(&self, timeout: Duration) -> Result<(), BackendError> {
        Ok(self
            .below_the_check()
            .busy_timeout(timeout)
            .map_err(crate::error::Failure::from)?)
    }
}

/// A connection with no key to an existing file, from the read-write opener
/// of module `limited` (no create; the test makes the file).
pub struct UnkeyedConnection {
    connection: LimitedConnection,
}

/// Opens the existing file at `path` with no key.
///
/// # Errors
///
/// A fault of the driver.
pub fn open_unkeyed_for_a_test(path: &Path) -> Result<UnkeyedConnection, BackendError> {
    Ok(UnkeyedConnection {
        connection: LimitedConnection::open_read_write(path)?,
    })
}

impl UnkeyedConnection {
    /// Runs `statement`: the number of rows it changed.
    ///
    /// # Errors
    ///
    /// A fault of the driver.
    pub fn execute_for_a_test(
        &self,
        statement: &str,
        values: &[TestValue],
    ) -> Result<usize, BackendError> {
        Ok(execute(self.connection.connection(), statement, values)?)
    }

    /// Reads `statement`: every row, each column as a [`TestValue`].
    ///
    /// # Errors
    ///
    /// A fault of the driver.
    pub fn query_for_a_test(
        &self,
        statement: &str,
        values: &[TestValue],
    ) -> Result<Vec<Vec<TestValue>>, BackendError> {
        Ok(query(self.connection.connection(), statement, values)?)
    }
}

/// Writes beside the database at `path` a copy with one byte of the root page
/// of `records` flipped, through `write` (this crate writes no file itself),
/// and returns the path of the copy. That page fails its HMAC at its first
/// read; a connect reads page 1 only, so it still succeeds on the copy.
///
/// # Errors
///
/// A refused connect, a fault of the driver or of `write`, and a root page
/// outside the file ([`io::ErrorKind::InvalidData`]).
pub fn failed_copy_for_a_test(
    path: &Path,
    key: &DatabaseKey,
    write: impl FnOnce(&Path, &[u8]) -> io::Result<()>,
) -> io::Result<PathBuf> {
    let backend =
        SqlCipherBackend::connect(path, key, Tables::Require).map_err(io::Error::other)?;
    let root = backend
        .below_the_check()
        .query_row(ROOT_OF_RECORDS, [], |row| row.get::<_, i64>(0))
        .map_err(|error| io::Error::other(fault(&error)))?;
    drop(backend);
    let mut bytes = std::fs::read(path)?;
    let flipped = usize::try_from(root)
        .ok()
        .and_then(|page| page.checked_sub(1))
        .and_then(|index| index.checked_mul(PAGE_SIZE))
        .and_then(|start| bytes.get_mut(start + PAGE_SIZE / 2))
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    *flipped ^= 0x01;
    let failed = path.with_file_name(FAILED_COPY_FILE);
    write(&failed, &bytes)?;
    Ok(failed)
}

#[cfg(test)]
mod tests;
