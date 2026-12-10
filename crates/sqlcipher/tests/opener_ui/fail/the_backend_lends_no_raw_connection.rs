// SPDX-License-Identifier: AGPL-3.0-only
//! The raw connection is never lent out by `AsRef`: on it a caller could run
//! SQL text below the page check, or lift the attached-database limit.
use pigeon_sqlcipher::SqlCipherBackend;

fn probe(backend: &SqlCipherBackend) -> &rusqlite::Connection {
    backend.as_ref()
}

fn main() {}
