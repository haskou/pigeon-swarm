// SPDX-License-Identifier: AGPL-3.0-only
//! A replace commits only a temporary that `NewFile::write_and_sync` made:
//! created exclusively, owner-only, written and synced. A raw path is refused.
use pigeon_fsio::barrier::replace;
use std::path::Path;

fn probe(directory: &Path) {
    let _ = replace(
        &directory.join("profile.db.rootkey.tmp"),
        &directory.join("profile.db.rootkey"),
    );
}

fn main() {}
