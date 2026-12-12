// SPDX-License-Identifier: AGPL-3.0-only
// A seed output is not copied (twin: `seed_purpose_twins::an_output_moves`).
fn copy(seed_bytes: &[u8; 64]) {
    if let Ok(root) = pigeon_crypto_primitives::seed::history_root_v1(seed_bytes) {
        let _second = root.clone();
    }
}

fn main() {
    let _ = copy;
}
