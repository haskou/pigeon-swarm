// SPDX-License-Identifier: AGPL-3.0-only
//! A new file that was kept (`into_file`) can no longer be discarded.
use pigeon_fsio::owner_only::NewFile;

fn probe(file: NewFile) {
    let _kept = file.into_file();
    let _ = file.discard();
}

fn main() {}
