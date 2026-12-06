// SPDX-License-Identifier: AGPL-3.0-only
//! A seeded generator by qualified path (E8).

pub fn f() {
    let _ = <rand09::rngs::StdRng as rand09::SeedableRng>::from_seed([0; 32]);
}
