// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::create` takes the profile lock:
//! a creation without one does not compile.
use pigeon_store::key_files::{KeyFile, KeyFiles};
use pigeon_key_protection_charter::KeyProtectionCharter;

fn probe(files: &KeyFiles<'_>, key_file: &KeyFile, charter: &KeyProtectionCharter) {
    let _ = files.create(key_file, None, charter);
}

fn main() {}
