// SPDX-License-Identifier: AGPL-3.0-only
// A seed output comes only from its purpose function, never from a block the
// caller filled (twin: `seed_purpose_twins::one_function_per_purpose`).
use pigeon_crypto_base::secret::Secret;
use pigeon_crypto_primitives::seed::IdentityKeySeed;

fn forge() -> IdentityKeySeed {
    IdentityKeySeed(Secret::zeroed())
}

fn main() {
    let _ = forge;
}
