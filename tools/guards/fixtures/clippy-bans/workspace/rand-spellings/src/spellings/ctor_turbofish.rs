// SPDX-License-Identifier: AGPL-3.0-only
//! An empty turbofish on a `SeedableRng` constructor through a bracketed type (E8).

pub fn f() {
    use rand09::SeedableRng as _;
    let _ = <rand09::rngs::StdRng>::from_seed::<>([0; 32]);
}
