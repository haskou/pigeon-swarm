// SPDX-License-Identifier: AGPL-3.0-only
// A hedge key is made only from the root key bytes: its field is private (twin:
// `random_purpose_twins::a_hedge_key_comes_from_the_root_key`).
use pigeon_crypto_base::secret::Secret;
use pigeon_crypto_primitives::random::hedge::HedgeKey;

fn forge() -> HedgeKey {
    HedgeKey(Secret::zeroed())
}

fn main() {
    let _ = forge;
}
