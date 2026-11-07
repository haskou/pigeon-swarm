// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::remove_profile` takes the profile lock and the T1 source: removing
//! a profile without them does not compile (cards PS-865 finding E5, PS-963).
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>) {
    let _ = files.remove_profile();
}

fn main() {}
