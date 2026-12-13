// SPDX-License-Identifier: AGPL-3.0-only
// The wrap key takes a `PwKey` then a `Factor`, never two byte strings or the
// two crossed (twin: `password_chain_purpose_twins::the_wrap_key_has_one_function_per_mode`).
use pigeon_crypto_primitives::factor::Factor;
use pigeon_crypto_primitives::password::PwKey;
use pigeon_crypto_primitives::unlock;

fn crossed(pw: &PwKey, factor: &Factor) {
    let _ = unlock::password_and_factor(factor, pw);
    let _ = unlock::password_only(&[0_u8; 32]);
    let _ = unlock::factor_only(factor, &[0_u8; 15]);
}

fn main() {
    let _ = crossed;
}
