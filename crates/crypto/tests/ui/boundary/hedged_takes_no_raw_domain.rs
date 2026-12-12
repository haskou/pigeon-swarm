// SPDX-License-Identifier: AGPL-3.0-only
// A hedged derivation takes a `HedgeDomain`, never a label (twin:
// `random_purpose_twins::a_hedged_value_has_one_path`).
use pigeon_crypto_primitives::random::hedge::{HedgeKey, hedged};

fn derive(hedge_key: &HedgeKey) {
    let mut out = [0_u8; 12];
    let _ = hedged(
        b"pigeon.random.wrap-nonce.v1",
        hedge_key,
        &[],
        &[],
        &mut out,
    );
}

fn main() {
    let _ = derive;
}
