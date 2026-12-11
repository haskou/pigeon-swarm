// SPDX-License-Identifier: AGPL-3.0-only
//! A stored row holds a record value (it may be a secret): never printed.
use pigeon_sqlcipher::RawRow;

fn needs_debug<T: std::fmt::Debug>() {}

fn main() {
    needs_debug::<RawRow>();
}
