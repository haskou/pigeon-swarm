// SPDX-License-Identifier: AGPL-3.0-only
//! A driver connection opened anywhere else (no attached-database limit, any
//! open flags) does not become a backend by `From`.
use pigeon_sqlcipher::SqlCipherBackend;

fn probe(raw: rusqlite::Connection) -> SqlCipherBackend {
    raw.into()
}

fn main() {}
