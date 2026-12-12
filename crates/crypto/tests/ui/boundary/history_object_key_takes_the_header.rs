// SPDX-License-Identifier: AGPL-3.0-only
// The object key takes the 35 header bytes of a parsed header, never a label
// or any other slice of another length (twin:
// `storage_keys_purpose_twins::the_history_root_makes_the_object_key`).
use pigeon_crypto_primitives::seed::HistoryRoot;

fn derive(root: &HistoryRoot) {
    let _ = root.object_key(b"pigeon.history.object-key.v1");
}

fn main() {
    let _ = derive;
}
