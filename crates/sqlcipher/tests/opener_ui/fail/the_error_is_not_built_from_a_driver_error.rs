// SPDX-License-Identifier: AGPL-3.0-only
//! The error converts from no driver error: a public `From<rusqlite::Error>`
//! would name the driver in the public surface and could carry its message
//! (a path, SQL text) into a variant.
use pigeon_sqlcipher::BackendError;

fn probe(error: rusqlite::Error) -> BackendError {
    error.into()
}

fn main() {}
