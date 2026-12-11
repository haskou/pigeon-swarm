// SPDX-License-Identifier: AGPL-3.0-only
//! Nor formatted for a user or a log.
use pigeon_sqlcipher::RawRow;

fn needs_display<T: std::fmt::Display>() {}

fn main() {
    needs_display::<RawRow>();
}
