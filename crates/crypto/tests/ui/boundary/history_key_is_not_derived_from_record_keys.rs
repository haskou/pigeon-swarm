// SPDX-License-Identifier: AGPL-3.0-only
// The record keys make tags and sums only: they have no object key (twin:
// `storage_keys_purpose_twins::the_history_root_makes_the_object_key`).
use pigeon_crypto_primitives::local_protection::RecordKeys;

fn derive(keys: &RecordKeys, header: &[u8; 35]) {
    let _ = keys.object_key(header);
}

fn main() {
    let _ = derive;
}
