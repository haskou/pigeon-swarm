// SPDX-License-Identifier: AGPL-3.0-only
// The object key is the key adapter's `ObjectKey`: the wrap functions refuse
// it (twin: `storage_keys_purpose_twins::the_object_key_seals_an_object`).
use pigeon_crypto_primitives::seed::HistoryRoot;

fn seal(root: &HistoryRoot, header: &[u8; 35]) {
    let object_key = root.object_key(header).unwrap();
    let mut body = [0_u8; 4];
    let _ = pigeon_keys::aead::seal_wrap(&object_key, &[0_u8; 12], b"", &mut body);
}

fn main() {
    let _ = seal;
}
