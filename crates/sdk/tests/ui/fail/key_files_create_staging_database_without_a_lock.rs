// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::create_staging_database` takes the profile lock: building the
//! staging database of a creation without it does not compile (card PS-868,
//! SL-PS866 F2).
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>, key: &DatabaseKey) {
    let _ = files.create_staging_database(key);
}

fn main() {}
