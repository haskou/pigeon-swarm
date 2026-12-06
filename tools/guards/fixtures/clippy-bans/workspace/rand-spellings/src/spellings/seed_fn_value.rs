// SPDX-License-Identifier: AGPL-3.0-only
//! The constructor passed as a value (E8).

pub fn f() {
    use rand09::SeedableRng;
    let _ = rand09::rngs::StdRng::seed_from_u64;
}
