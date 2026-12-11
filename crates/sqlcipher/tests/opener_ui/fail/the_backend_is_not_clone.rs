// SPDX-License-Identifier: AGPL-3.0-only
//! A backend is not cloned: one connection, one owner, one write lock.
use pigeon_sqlcipher::SqlCipherBackend;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<SqlCipherBackend>();
}
