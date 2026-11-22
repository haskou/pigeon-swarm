// SPDX-License-Identifier: AGPL-3.0-only
//! The module that creates, unlocks and re-wraps a root key and calls the T1
//! store is private to the crate (card PS-959, holder SL-HOLD-PS959-r3 6/8,
//! mutant mp5): no caller reaches its set-up, clearing or clean-up (E0603).
use pigeon_sdk::profile::key_protection::clear_incomplete_creation;

fn main() {
    let _ = clear_incomplete_creation;
}
