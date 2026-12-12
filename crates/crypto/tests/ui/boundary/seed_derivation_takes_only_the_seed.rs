// SPDX-License-Identifier: AGPL-3.0-only
// A purpose function takes the seed and nothing else: no label, salt or length
// rides along as a second argument (twin: `seed_purpose_twins::one_function_per_purpose`).
fn main() {
    let _ = pigeon_crypto_primitives::seed::identity_key(&[0_u8; 64], b"chosen.label.v1");
}
