// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::remove_staging` takes the profile lock: removing the staging
//! database of a creation without it does not compile (card PS-866).
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>) {
    let _ = files.remove_staging();
}

fn main() {}
