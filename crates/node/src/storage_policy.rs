// SPDX-License-Identifier: AGPL-3.0-only
//! The storage policy of the node's `SQLite` files that hold ciphertext of other
//! people: `mailboxes.db` and `intro.db`. It is the policy of `crates/store` (spec
//! section 3.3): a deleted or expired blob must not stay readable on the disk.
//!
//! `secure_delete` ON (freed pages are zeroed), `journal_mode` DELETE (no WAL, whose
//! old frames keep superseded pages until a checkpoint), `synchronous` FULL (the
//! journal mode is only durable with it) and `temp_store` MEMORY (no temporary file).
//!
//! [`apply_policy`] sets the four and [`verify_policy`] reads every one back: a
//! policy that did not take hold (for example a database another process holds in WAL
//! mode) fails the open, naming the setting and what `SQLite` reported, never a row.
//!
//! The record databases of `crate::records` are not under this policy: they hold
//! public signed records, not ciphertext (ADR 0021 section 2.7, `docs/guide/node.md`).

use rusqlite::Connection;

/// What `PRAGMA secure_delete` reports for `ON`.
const SECURE_DELETE_ON: i64 = 1;
/// What `PRAGMA synchronous` reports for `FULL`.
const SYNCHRONOUS_FULL: i64 = 2;
/// What `PRAGMA temp_store` reports for `MEMORY`.
const TEMP_STORE_MEMORY: i64 = 2;

/// A storage policy that could not be applied or did not take hold.
#[derive(Debug, thiserror::Error)]
pub enum StoragePolicyError {
    /// `SQLite` failed while the policy was set or read.
    #[error("storage policy")]
    Database(#[from] rusqlite::Error),
    /// A setting reads back as something other than the policy.
    #[error("the storage policy did not take hold: {setting} is {found}, expected {expected}")]
    NotHeld {
        /// The pragma.
        setting: &'static str,
        /// What `SQLite` reported.
        found: String,
        /// What the policy requires.
        expected: &'static str,
    },
}

/// Sets the pragmas of the module documentation on `connection`.
///
/// # Errors
/// [`StoragePolicyError::Database`] when `SQLite` refuses a pragma.
pub fn apply_policy(connection: &Connection) -> Result<(), StoragePolicyError> {
    // `journal_mode` returns a row, so it cannot go through `execute_batch`.
    connection.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
    connection.execute_batch(
        "PRAGMA secure_delete = ON; PRAGMA synchronous = FULL; PRAGMA temp_store = MEMORY;",
    )?;
    Ok(())
}

/// Reads every pragma of the module documentation back.
///
/// # Errors
/// [`StoragePolicyError::NotHeld`] for the first setting that is not the
/// policy; [`StoragePolicyError::Database`] when `SQLite` fails to answer.
pub fn verify_policy(connection: &Connection) -> Result<(), StoragePolicyError> {
    let journal_mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    // An in-memory database has no journal file and reports `memory`.
    if !matches!(journal_mode.as_str(), "delete" | "memory") {
        return Err(StoragePolicyError::NotHeld {
            setting: "journal_mode",
            found: journal_mode,
            expected: "delete",
        });
    }
    expect_number(connection, "secure_delete", SECURE_DELETE_ON, "1 (on)")?;
    expect_number(connection, "synchronous", SYNCHRONOUS_FULL, "2 (full)")?;
    expect_number(connection, "temp_store", TEMP_STORE_MEMORY, "2 (memory)")
}

fn expect_number(
    connection: &Connection,
    setting: &'static str,
    wanted: i64,
    expected: &'static str,
) -> Result<(), StoragePolicyError> {
    let found: i64 = connection.query_row(&format!("PRAGMA {setting}"), [], |row| row.get(0))?;
    if found == wanted {
        Ok(())
    } else {
        Err(StoragePolicyError::NotHeld {
            setting,
            found: found.to_string(),
            expected,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection with the whole policy applied except `exception`, which is
    /// set by the caller.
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
    fn a_file_in_wal_mode_fails_the_check_naming_the_journal() {
        let directory = tempfile::tempdir().unwrap();
        let connection = Connection::open(directory.path().join("policy.db")).unwrap();
        apply_policy(&connection).unwrap();
        connection
            .query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
            .unwrap();
        let error = verify_policy(&connection).unwrap_err();
        assert!(error.to_string().contains("journal_mode is wal"), "{error}");
    }

    #[test]
    fn a_connection_that_does_not_sync_fully_fails_the_check() {
        let connection = connection_with_policy_but("PRAGMA synchronous = NORMAL;");
        let error = verify_policy(&connection).unwrap_err();
        assert!(error.to_string().contains("synchronous is 1"), "{error}");
    }

    #[test]
    fn a_connection_with_temporary_files_fails_the_check() {
        let connection = connection_with_policy_but("PRAGMA temp_store = FILE;");
        let error = verify_policy(&connection).unwrap_err();
        assert!(error.to_string().contains("temp_store is 1"), "{error}");
    }

    #[test]
    fn a_connection_with_secure_delete_off_fails_the_check() {
        let connection = connection_with_policy_but("PRAGMA secure_delete = OFF;");
        let error = verify_policy(&connection).unwrap_err();
        assert!(error.to_string().contains("secure_delete is 0"), "{error}");
    }

    #[test]
    fn a_database_failure_names_the_policy_and_leaves_its_cause_to_the_source() {
        use std::error::Error as _;

        let error = StoragePolicyError::from(rusqlite::Error::InvalidQuery);
        assert_eq!(error.to_string(), "storage policy");
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(rusqlite::Error::InvalidQuery.to_string())
        );
    }
}
