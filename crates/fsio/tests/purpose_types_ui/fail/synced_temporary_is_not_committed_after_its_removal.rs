// SPDX-License-Identifier: AGPL-3.0-only
//! A removed temporary is spent: it cannot be committed afterwards.
use pigeon_fsio::barrier::{SyncedTemporary, replace};
use std::path::Path;

fn probe(temporary: SyncedTemporary, key_file: &Path) {
    let _ = temporary.remove();
    let _ = replace(temporary, key_file);
}

fn main() {}
