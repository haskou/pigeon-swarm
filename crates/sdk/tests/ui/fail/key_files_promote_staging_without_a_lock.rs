// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::promote_staging` takes the profile lock: renaming a staging
//! database onto the database path without it does not compile (card PS-866).
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>) {
    let _ = files.promote_staging();
}

fn main() {}
