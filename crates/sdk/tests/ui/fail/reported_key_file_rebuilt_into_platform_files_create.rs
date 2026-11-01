// SPDX-License-Identifier: AGPL-3.0-only
//! What a `ReportedKeyFile` shows rebuilds the path of a live key file, but no
//! mutator takes a path: the rebuilt path does not compile here (card PS-865,
//! finding E9).
use pigeon_store::key_files::{FileSystem, PlatformFiles, KeyFiles};
use std::path::PathBuf;

fn probe(files: &KeyFiles<'_>) {
    for (reported, _owner_only) in files.owner_only_modes(0x01) {
        let rebuilt = PathBuf::from(reported.to_string());
        let _ = PlatformFiles.create_new_atomically(&rebuilt, b"garbage");
    }
}

fn main() {}
