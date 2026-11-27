// SPDX-License-Identifier: AGPL-3.0-only
//! A raw identifier for a `SeedableRng` constructor (E8).

pub fn f() {
    use rand09::SeedableRng as _;
    let _ = rand09::rngs::StdRng::r#seed_from_u64(1);
}
