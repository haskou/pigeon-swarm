// SPDX-License-Identifier: AGPL-3.0-only
//! The crate re-exports no item of the driver, so no consumer reaches
//! `rusqlite::Connection::open_in_memory` or `set_limit` through it.
use pigeon_sqlcipher::rusqlite;

fn main() {
    let _ = rusqlite::Connection::open_in_memory();
}
