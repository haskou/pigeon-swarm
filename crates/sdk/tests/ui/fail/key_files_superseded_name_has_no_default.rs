// SPDX-License-Identifier: AGPL-3.0-only
//! A `SupersededName` has no default value: an empty name minted from nothing
//! does not compile (card PS-843, holder SL-HOLD-PS843-r2 7/6 item 1).
use pigeon_store::key_files::SupersededName;

fn probe() -> SupersededName {
    SupersededName::default()
}

fn main() {}
