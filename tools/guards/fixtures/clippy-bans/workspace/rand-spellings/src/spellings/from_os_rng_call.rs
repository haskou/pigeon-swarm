// SPDX-License-Identifier: AGPL-3.0-only
//! `from_os_rng` of rand_core 0.9 (E8).

pub fn f() {
    use rand09::SeedableRng;
    let _ = rand09::rngs::StdRng::from_os_rng();
}
