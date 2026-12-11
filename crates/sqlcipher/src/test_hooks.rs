// SPDX-License-Identifier: AGPL-3.0-only
//! The planting hooks of the tests of `pigeon-store`, behind the
//! `test-support` feature (enabled by the `[dev-dependencies]` of
//! `pigeon-store`; `tools/dev/product-artifact-check.sh` keeps them out of
//! every product binary) and in the unit tests of this crate, which test
//! them. The tests plant rows, heads and pages below the store and read
//! pragmas through them. No hook takes or returns an item of the `SQLite`
//! driver, and every connection still comes from the openers of module
//! `limited`, with the limit of attached databases at 0.

use std::path::Path;
use std::time::Duration;

use rusqlite::types::{Value, ValueRef};
use rusqlite::{Connection, params_from_iter};

use crate::backend::SqlCipherBackend;
use crate::error::{BackendError, Failure};
use crate::limited::LimitedConnection;

/// The page size of a store file (`cipher_page_size` of the policy) and of the
/// plain `SQLite` files of the page tests, for the tests that cut a file into
/// its pages.
pub const PAGE_SIZE: usize = 4096;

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
    /// The value of `pragma` as text, read through the authentication check.
    ///
    /// # Errors
    ///
    /// The classes of every operation.
    pub fn pragma_for_a_test(&self, pragma: &'static str) -> Result<String, BackendError> {
        Ok(self.pragma(pragma)?)
    }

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

#[cfg(test)]
mod tests;
