// SPDX-License-Identifier: AGPL-3.0-only
// The record keys are not cloned: a second copy would be a second block of key
// bytes (twin: `storage_keys_purpose_twins::the_database_key_makes_the_record_keys`).
use pigeon_crypto_primitives::local_protection::RecordKeys;

fn duplicate(keys: RecordKeys) -> RecordKeys {
    keys.clone()
}

fn main() {
    let _ = duplicate;
}
