// SPDX-License-Identifier: AGPL-3.0-only
// The record keys come from a database key of 32 bytes, never from a history
// root (twin: `storage_keys_purpose_twins::the_database_key_makes_the_record_keys`).
use pigeon_crypto_primitives::local_protection;
use pigeon_crypto_primitives::seed::HistoryRoot;

fn derive(root: &HistoryRoot) {
    let _ = local_protection::record_keys(root);
}

fn main() {
    let _ = derive;
}
