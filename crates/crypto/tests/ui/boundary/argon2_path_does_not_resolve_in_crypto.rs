// SPDX-License-Identifier: AGPL-3.0-only
// `pigeon-crypto` has no edge to `argon2`: the one password-key derivation is
// `pigeon_crypto_primitives::password` (twin: `password_chain_purpose_twins::the_password_key_has_one_path`).
use argon2::Argon2;

fn main() {
    let _ = std::any::type_name::<Argon2<'static>>();
}
