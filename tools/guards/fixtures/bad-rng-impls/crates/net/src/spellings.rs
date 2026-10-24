// SPDX-License-Identifier: AGPL-3.0-only
//! The spellings of an implementation (one finding per line listed in
//! `tests/rng_impls.rs`), and the forms that implement nothing.

pub struct W<T>(T);

impl<T> rand_core::RngCore for W<T> {}
impl<T: Clone> ::rand_core::TryRng for W<T> where T: Send {}
unsafe impl rand_core::CryptoRng for Unsafe {}

pub mod nested {
    pub mod deeper {
        impl rand_core::RngCore for Deep {}
    }
}

fn in_a_function() {
    struct Local;
    impl rand_core::SeedableRng for Local {}
}

macro_rules! make_generator {
    ($t:ty) => {
        impl rand_core::RngCore for $t {}
    };
}

mod reexport {
    pub use rand_core::RngCore;
}
impl reexport::RngCore for Reexported {}

use rand_core::RngCore as Renamed;
use rand_core::{CryptoRng as _, TryRng};

// Not implementations: nothing below is reported.
impl W<u8> {}
impl Clone for Unrelated {}
impl<T: rand_core::RngCore> Wrapper for T {}
fn argument(source: impl rand_core::RngCore) {}
fn returned() -> impl rand_core::CryptoRng {}
fn dynamic(source: &mut dyn rand_core::RngCore) {}
