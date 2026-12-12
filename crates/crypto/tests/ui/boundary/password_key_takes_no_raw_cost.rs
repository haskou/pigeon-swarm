// SPDX-License-Identifier: AGPL-3.0-only
// No password-key derivation takes a cost number: the cost is the validated
// `Cost` (twin: `password_chain_purpose_twins::a_cost_is_validated`).
fn main() {
    let _ = pigeon_crypto_primitives::password::pw_key(b"pw", &[0_u8; 16], 262_144);
}
