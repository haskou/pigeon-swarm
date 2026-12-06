// SPDX-License-Identifier: AGPL-3.0-only
//! `from_entropy` of rand_core 0.6 (E12).

pub fn f<R: rand_core06::SeedableRng>() -> R {
    R::from_entropy()
}
