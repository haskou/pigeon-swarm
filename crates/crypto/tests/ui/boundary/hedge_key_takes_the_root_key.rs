// SPDX-License-Identifier: AGPL-3.0-only
// The hedge key is made of a root key, never of raw bytes (twin:
// `random_purpose_twins::a_hedge_key_comes_from_the_root_key`).
use pigeon_crypto_primitives::random::hedge::HedgeKey;

fn derive() {
    let _ = HedgeKey::derive(&[0_u8; 32]);
}

fn main() {
    let _ = derive;
}
