// SPDX-License-Identifier: AGPL-3.0-only
//! `change_kind_to_t1` takes the token of a checked T1 re-wrap,
//! not a bare recorded attempt: a move onto T1 whose wrap was not
//! proven against this key file's wrapped root key and database
//! key does not compile (refused a bare lock before it).
use pigeon_platform::key_files::RecordedAttempt;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>, attempt: RecordedAttempt<'_>, charter: &KeyProtectionCharter) {
    let _ = files.change_kind_to_t1(attempt, charter);
}

fn main() {}
