// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::create` takes the key protection charter as its last argument (ADR 0004 section
//! 13.3): a call without it does not compile (E0061), so only a crate that can name
//! `pigeon-key-protection-charter` changes the key files this way (control:
//! `pass/key_protection_charter_twins.rs`).
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFile, KeyFiles, Locator};

fn without_charter(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    key_file: &KeyFile,
    locator: Option<&Locator>,
) {
    let _ = files.create(lock, key_file, locator);
}

fn main() {
    let _ = without_charter;
}
