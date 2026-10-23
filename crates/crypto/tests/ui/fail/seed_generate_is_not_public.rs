// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::seed::Seed;

// ADR 0001 section 2.5 test (a): `Seed::generate` is `pub(crate)`; a dependent
// crate makes a new seed only through `creation::begin`.
fn make(rng: &mut dyn rand09::CryptoRng) {
    let _ = Seed::generate(rng);
}

fn main() {
    let _ = make;
}
