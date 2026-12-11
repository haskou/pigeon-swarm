// SPDX-License-Identifier: AGPL-3.0-only
//! Nor by `TryFrom`: a fallible conversion would still accept a connection
//! that skipped the opener.
use pigeon_sqlcipher::SqlCipherBackend;

fn probe(raw: rusqlite::Connection) -> SqlCipherBackend {
    SqlCipherBackend::try_from(raw).unwrap()
}

fn main() {}
