// SPDX-License-Identifier: AGPL-3.0-only
// The two record keys are private fields (twin:
// `storage_keys_purpose_twins::the_database_key_makes_the_record_keys`).
use pigeon_crypto_primitives::local_protection::RecordKeys;

fn read(keys: &RecordKeys) {
    let _ = &keys.tag_key;
}

fn main() {
    let _ = read;
}
