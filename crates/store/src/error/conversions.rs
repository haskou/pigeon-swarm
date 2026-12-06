// SPDX-License-Identifier: AGPL-3.0-only
//! The conversions of the errors of the file system and of the `SQLite` driver
//! into [`StoreError`]. They keep the error kind or the extended result code only,
//! never a path or a message; this is the one place that names the driver's
//! error type (ADR 0028 section 2.1, rule 7).

use super::StoreError;

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        match error {
            rusqlite::Error::SqliteFailure(failure, _) => {
                Self::BackendFault(Some(failure.extended_code))
            }
            _ => Self::BackendFault(None),
        }
    }
}
