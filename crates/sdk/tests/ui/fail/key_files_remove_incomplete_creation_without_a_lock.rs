// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::remove_incomplete_creation` takes the profile lock: removing a
//! key file without it does not compile (card PS-865).
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>) {
    let _ = files.remove_incomplete_creation();
}

fn main() {}
