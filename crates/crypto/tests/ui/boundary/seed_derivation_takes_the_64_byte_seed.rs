// SPDX-License-Identifier: AGPL-3.0-only
// The input is the 64 canonical seed bytes, never a shorter key (twin:
// `seed_purpose_twins::one_function_per_purpose`).
fn main() {
    let _ = pigeon_crypto_primitives::seed::history_root_v1(&[0_u8; 32]);
}
