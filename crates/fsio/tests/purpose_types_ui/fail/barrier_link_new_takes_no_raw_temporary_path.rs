// SPDX-License-Identifier: AGPL-3.0-only
//! An exclusive create links only a temporary that `NewFile::write_and_sync`
//! made. A raw path is refused.
use pigeon_fsio::barrier::link_new;
use std::path::Path;

fn probe(directory: &Path) {
    let _ = link_new(
        &directory.join("profile.db.rootkey.tmp-0"),
        &directory.join("profile.db.rootkey"),
    );
}

fn main() {}
