// SPDX-License-Identifier: AGPL-3.0-only
// A seed output has no default value (twin:
// `seed_purpose_twins::one_function_per_purpose`).
use pigeon_crypto_primitives::seed::IdentityPqSeed;

fn zero() -> IdentityPqSeed {
    IdentityPqSeed::default()
}

fn main() {
    let _ = zero;
}
