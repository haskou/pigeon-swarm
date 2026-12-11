// SPDX-License-Identifier: AGPL-3.0-only
//! Nor by an accessor: the unchecked connection of the tests is not part of
//! the public surface.
use pigeon_sqlcipher::SqlCipherBackend;

fn probe(backend: &SqlCipherBackend) {
    let _ = backend.connection();
}

fn main() {}
