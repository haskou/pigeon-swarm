// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::create_staging_database_for_attempt` takes the key protection charter as its last
//! argument (ADR 0004 section 13.3): a call without it does not compile (E0061), so only a crate
//! that can name `pigeon-key-protection-charter` changes the key files this way (control:
//! `pass/key_protection_charter_twins.rs`).
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_platform::keystore::RecordedAttempt;
use pigeon_store::key_files::KeyFiles;

fn without_charter(files: &KeyFiles<'_>, attempt: &mut RecordedAttempt<'_>, key: &DatabaseKey) {
    let _ = files.create_staging_database_for_attempt(attempt, key);
}

fn main() {
    let _ = without_charter;
}
