// SPDX-License-Identifier: AGPL-3.0-only
//! A constructor under a `SeedableRng` bound (E8).

pub fn f<R: rand09::SeedableRng>() -> R {
    R::from_seed(Default::default())
}
