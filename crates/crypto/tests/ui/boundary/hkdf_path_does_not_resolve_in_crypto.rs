// SPDX-License-Identifier: AGPL-3.0-only
// `pigeon-crypto` has no edge to `hkdf`: every hedged derivation is
// `pigeon_crypto_primitives::random::hedge::hedged` (twin:
// `random_purpose_twins::a_hedged_value_has_one_path`).
use hkdf::Hkdf;

fn main() {
    let _ = std::any::type_name::<Hkdf<u8>>();
}
