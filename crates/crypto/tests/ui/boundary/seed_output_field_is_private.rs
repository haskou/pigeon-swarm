// SPDX-License-Identifier: AGPL-3.0-only
// The block of a seed output is a private field: the one exit is the consuming
// `into_secret` (twin: `seed_purpose_twins::the_block_leaves_by_value_once`).
fn read(seed_bytes: &[u8; 64]) {
    if let Ok(key) = pigeon_crypto_primitives::seed::identity_key(seed_bytes) {
        let _ = &key.0;
    }
}

fn main() {
    let _ = read;
}
