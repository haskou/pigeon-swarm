// SPDX-License-Identifier: AGPL-3.0-only
//! Nor by `Borrow`.
use std::borrow::Borrow;

use pigeon_sqlcipher::SqlCipherBackend;

fn probe(backend: &SqlCipherBackend) -> &rusqlite::Connection {
    Borrow::<rusqlite::Connection>::borrow(backend)
}

fn main() {}
