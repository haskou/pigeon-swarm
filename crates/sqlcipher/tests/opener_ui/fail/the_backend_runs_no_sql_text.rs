// SPDX-License-Identifier: AGPL-3.0-only
//! The backend runs only its own statements: no caller hands it SQL text, so
//! no caller can try `ATTACH` or `VACUUM INTO` on the opener's result.
use pigeon_sqlcipher::SqlCipherBackend;

fn probe(backend: &SqlCipherBackend) {
    let _ = backend.execute_batch("ATTACH DATABASE 'plain.db' AS plain KEY ''");
}

fn main() {}
