// SPDX-License-Identifier: AGPL-3.0-only
//! A stored row is never copied out of its zeroizing buffer.
use pigeon_sqlcipher::RawRow;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<RawRow>();
}
