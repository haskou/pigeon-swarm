// SPDX-License-Identifier: AGPL-3.0-only
// A history root has no byte exit: it only makes the object key of a header
// (twin: `storage_keys_purpose_twins::the_history_root_makes_the_object_key`).
use pigeon_crypto_primitives::seed::HistoryRoot;

fn read(root: HistoryRoot) {
    let _ = root.into_secret();
    let _ = root.expose();
    let _ = root.as_bytes();
}

fn main() {
    let _ = read;
}
