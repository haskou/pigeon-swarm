// SPDX-License-Identifier: AGPL-3.0-only
// The record keys cannot be printed (twin:
// `storage_keys_purpose_twins::the_database_key_makes_the_record_keys`).
use pigeon_crypto_primitives::local_protection::RecordKeys;

fn print(keys: &RecordKeys) -> String {
    format!("{keys:?}")
}

fn main() {
    let _ = print;
}
