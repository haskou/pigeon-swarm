// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::create` takes the profile lock: a creation without one does not
//! compile (card PS-865, finding E4).
use pigeon_store::key_files::{KeyFile, KeyFiles};

fn probe(files: &KeyFiles<'_>, key_file: &KeyFile) {
    let _ = files.create(key_file, None);
}

fn main() {}
