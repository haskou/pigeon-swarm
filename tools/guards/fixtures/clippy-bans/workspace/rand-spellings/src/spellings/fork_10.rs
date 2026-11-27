// SPDX-License-Identifier: AGPL-3.0-only
//! `fork` of rand_core 0.10 (E12).

pub fn f(generator: &mut rand10::rngs::StdRng) {
    use rand10::SeedableRng as _;
    let _ = generator.fork();
}
