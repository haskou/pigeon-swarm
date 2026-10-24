// SPDX-License-Identifier: AGPL-3.0-only
//! A macro written in one file and used from another: the `impl` is in the
//! body here, so this file is where it is refused (PS-367).

#[macro_export]
macro_rules! make_rng {
    ($t:ty) => {
        impl ::rand_core::RngCore for $t {}
    };
}

// A second definition that takes the trait as a fragment: refused as an
// unreadable header.
#[macro_export]
macro_rules! make_any {
    ($tr:path, $t:ty) => {
        impl $tr for $t {}
    };
}
