// SPDX-License-Identifier: AGPL-3.0-only
//! Nor through `Deref`, which would forward every driver method, `set_limit`
//! and `execute_batch` included.
use pigeon_sqlcipher::SqlCipherBackend;

fn probe(backend: SqlCipherBackend) {
    let _ = &*backend;
}

fn main() {}
