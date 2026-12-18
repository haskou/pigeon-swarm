// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::create_t1` takes the key protection charter as its last argument (ADR 0004 section
//! 13.3): a call without it does not compile (E0061), so only a crate that can name
//! `pigeon-key-protection-charter` changes the key files this way (control:
//! `pass/key_protection_charter_twins.rs`).
use pigeon_platform::keystore::RecordedAttempt;
use pigeon_store::key_files::{KeyFile, KeyFiles};

fn without_charter(files: &KeyFiles<'_>, attempt: RecordedAttempt<'_>, key_file: &KeyFile) {
    let _ = files.create_t1(attempt, key_file);
}

fn main() {
    let _ = without_charter;
}
