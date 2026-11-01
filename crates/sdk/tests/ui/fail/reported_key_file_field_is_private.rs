// SPDX-License-Identifier: AGPL-3.0-only
//! The path inside a `ReportedKeyFile` is a private field (card PS-862).
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>) {
    for (reported, _owner_only) in files.owner_only_modes(0x01) {
        let _ = reported.0;
    }
}

fn main() {}
