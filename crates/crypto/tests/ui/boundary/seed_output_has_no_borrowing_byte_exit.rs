// SPDX-License-Identifier: AGPL-3.0-only
// A seed output has no borrowing byte getter (no `expose`, no `Deref` to the
// block): the bytes leave only by value, once (twin:
// `seed_purpose_twins::the_block_leaves_by_value_once`).
fn read(seed_bytes: &[u8; 64]) {
    if let Ok(key) = pigeon_crypto_primitives::seed::identity_pq(seed_bytes) {
        let _ = key.expose();
    }
}

fn main() {
    let _ = read;
}
