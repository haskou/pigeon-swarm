// SPDX-License-Identifier: AGPL-3.0-only
// No public function takes the `R` of a hedged derivation: the one that does
// is private to the module (twin: `random_purpose_twins::a_hedged_value_has_one_path`).
use pigeon_crypto_primitives::random::hedge::derive_from_pieces;

fn plant() {
    let mut out = [0_u8; 12];
    derive_from_pieces(Some(&[1; 32]), &[], &[], b"", &mut out);
}

fn main() {
    let _ = plant;
}
