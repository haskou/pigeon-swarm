// SPDX-License-Identifier: AGPL-3.0-only
// No seed derivation takes a caller-chosen label: the one expander of the
// primitive layer is private to it (twin: `seed_purpose_twins::one_function_per_purpose`).
fn main() {
    let _ = pigeon_crypto_primitives::seed::expand_label(&[0_u8; 64], b"chosen.label.v1");
}
