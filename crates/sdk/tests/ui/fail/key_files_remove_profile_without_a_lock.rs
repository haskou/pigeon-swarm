// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::remove_profile` takes the profile lock: removing a profile
//! without it does not compile (card PS-865, finding E5).
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>) {
    let _ = files.remove_profile();
}

fn main() {}
