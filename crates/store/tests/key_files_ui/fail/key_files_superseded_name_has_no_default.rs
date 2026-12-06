// SPDX-License-Identifier: AGPL-3.0-only
//! A `SupersededName` has no default value: an
//! empty name minted from nothing does not compile.
use pigeon_store::key_files::SupersededName;

fn probe() -> SupersededName {
    SupersededName::default()
}

fn main() {}
