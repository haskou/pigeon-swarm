// SPDX-License-Identifier: AGPL-3.0-only
//! The two openers are private to the crate: the only way to a connection is
//! `SqlCipherBackend::connect`.
use pigeon_sqlcipher::limited::LimitedConnection;

fn main() {
    let _ = LimitedConnection::open_in_memory();
}
