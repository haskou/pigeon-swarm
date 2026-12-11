// SPDX-License-Identifier: AGPL-3.0-only
//! One synced temporary reaches one commit: a temporary given to `replace`
//! is moved, so it cannot also be linked elsewhere.
use pigeon_fsio::barrier::{SyncedTemporary, link_new, replace};
use std::path::Path;

fn probe(temporary: SyncedTemporary, key_file: &Path, other: &Path) {
    let _ = replace(temporary, key_file);
    let _ = link_new(temporary, other);
}

fn main() {}
