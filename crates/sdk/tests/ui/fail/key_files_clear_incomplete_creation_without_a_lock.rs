// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::clear_incomplete_creation` takes the
//! profile lock: removing the key file and the staging
//! database of a creation without it does not compile.
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>) {
    let _ = files.clear_incomplete_creation();
}

fn main() {}
