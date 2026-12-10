// SPDX-License-Identifier: AGPL-3.0-only
//! The two openers of the crate: every connection the backend uses comes from
//! here, with its limit of attached databases set to 0 before any SQL text
//! runs on it (spec section 3.15.7). `ATTACH`, `VACUUM INTO` and `VACUUM`
//! (and `sqlcipher_export`, which attaches) then fail on it and create no
//! file. No pragma changes a limit, so no SQL text can lift it. The module is
//! private and the connection field is private to it: a connection that
//! skipped the limit cannot become a [`LimitedConnection`], and no operation
//! takes anything else.

use std::path::Path;

use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags};

use crate::error::Failure;

/// The number of databases a connection may attach: none.
const ATTACHED_DATABASES: i32 = 0;

/// A connection whose limit of attached databases is 0.
pub(crate) struct LimitedConnection {
    connection: Connection,
}

impl LimitedConnection {
    /// Opens the database file at `path` read-write, never with create and
    /// never as a URI, and sets its limit before any SQL text.
    pub(crate) fn open_read_write(path: &Path) -> Result<Self, Failure> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NO_MUTEX),
        )?;
        refuse_attached_databases(&connection)?;
        Ok(Self { connection })
    }

    /// Opens a new in-memory database with the same limit, set before any SQL
    /// text: an in-memory connection could otherwise attach a file. The
    /// throwaway connection of the memory-security switch comes from here.
    pub(crate) fn open_in_memory() -> Result<Self, Failure> {
        let connection = Connection::open_in_memory()?;
        refuse_attached_databases(&connection)?;
        Ok(Self { connection })
    }

    /// The connection, for the statements of the backend.
    pub(crate) const fn connection(&self) -> &Connection {
        &self.connection
    }
}

/// Sets the limit of attached databases of `connection` to
/// [`ATTACHED_DATABASES`]; the first step on every connection, before any SQL
/// text. An error fails the open.
fn refuse_attached_databases(connection: &Connection) -> Result<(), Failure> {
    let _previous = connection.set_limit(Limit::SQLITE_LIMIT_ATTACHED, ATTACHED_DATABASES)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
