// SPDX-License-Identifier: AGPL-3.0-only
//! Why a generated block could not be produced. Every case stops the run: a
//! block built from a partial read would silently forbid less than it claims.

use std::path::PathBuf;

/// A run of the generator that could not complete (exit code 2).
#[derive(Debug, thiserror::Error)]
pub enum GenError {
    /// A file could not be read or written.
    #[error("cannot access {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// What the operating system said.
        #[source]
        source: std::io::Error,
    },
    /// A rustdoc JSON file did not parse.
    #[error("{path} is not JSON: {source}")]
    Json {
        /// The file.
        path: PathBuf,
        /// The parser's error.
        #[source]
        source: serde_json::Error,
    },
    /// Input that does not have the documented shape.
    #[error("{0}")]
    Malformed(String),
}

impl GenError {
    /// A [`GenError::Malformed`] from anything printable.
    pub fn malformed(message: impl Into<String>) -> Self {
        GenError::Malformed(message.into())
    }
}
