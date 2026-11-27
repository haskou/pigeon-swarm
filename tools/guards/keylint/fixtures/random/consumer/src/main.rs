// SPDX-License-Identifier: AGPL-3.0-only
//! A binary, so its integration test is analysed beside it. A member that is no row: every generator value of the set `GENERATOR_TYPES` it holds is reported,
//! whatever the spelling, and every implementation of a
//! generator trait is refused (clause (c), c1).

use rand09::{SeedableRng as _, TryRngCore as _};
use rand10::{RngExt as _, SeedableRng as _};

pub mod glob {
    use rand09::rngs::*;

    pub fn c01_a_bare_value_through_a_glob() {
        let _generator = OsRng; //~ RAND
    }
}

pub fn c02_a_full_path_value() {
    let _generator = rand09::rngs::OsRng; //~ RAND
}

pub fn c03_a_struct_literal() {
    let _generator = rand09::rngs::OsRng {}; //~ RAND
}

pub fn c04_an_alias_of_another_member() {
    let _generator = reexport::Entropy::default(); //~ RAND
    let _again = <reexport::Entropy as Default>::default(); //~ RAND
}

pub type C04Local = rand09::rngs::OsRng; //~ RAND

pub fn c04_a_local_alias() {
    let _generator = C04Local::default(); //~ RAND
}

pub fn c05_a_sink_takes_an_inferred_default(_generator: rand09::rngs::OsRng) {} //~ RAND

pub fn c05_an_inferred_default_reaches_the_sink() {
    c05_a_sink_takes_an_inferred_default(Default::default()); //~ RAND
}

pub fn c06_a_function_pointer() {
    let _pointer = <rand09::rngs::OsRng as rand09::TryRngCore>::try_fill_bytes; //~ RAND
}

pub fn c07_a_closure_that_builds_the_generator() -> impl FnMut() {
    || {
        let _generator = rand09::rngs::OsRng; //~ RAND
    }
}

pub fn c08_a_system_generator_of_rand_10() {
    let _generator = rand10::rngs::SysRng; //~ RAND
}

pub fn c09_a_thread_generator_of_each_series() {
    let _generator = rand09::rngs::ThreadRng::default(); //~ RAND
    let _again = rand10::rngs::ThreadRng::default(); //~ RAND
}

pub fn c10_a_sink_takes_an_inferred_thread_generator(_generator: rand09::rngs::ThreadRng) {} //~ RAND

pub fn c10_an_inferred_default_reaches_the_thread_sink() {
    c10_a_sink_takes_an_inferred_thread_generator(Default::default()); //~ RAND
}

pub fn c11_an_unwrapped_generator() {
    let _wrapped = rand09::rngs::OsRng.unwrap_err(); //~ RAND
}

pub fn c12_a_system_generator_of_getrandom() {
    let _generator = getrandom04::SysRng; //~ RAND
}

pub static C13_A_STATIC: rand09::rngs::OsRng = rand09::rngs::OsRng; //~ RAND

macro_rules! built_generator {
    () => {
        rand09::rngs::OsRng
    };
}

pub fn c14_a_generator_written_by_a_macro() {
    let _generator = built_generator!(); //~ RAND
}

pub fn every_locked_version_of_the_operating_system_generator() {
    let _first = rand_core06::OsRng; //~ RAND
    let _second = rand_core09::OsRng; //~ RAND
}

pub fn the_mock_generator() {
    let _mock = rand09::rngs::mock::StepRng::new(1, 1); //~ RAND
}

/// Pass controls: a generator that holds no operating-system state, and the versions of the crates that
/// are only named.
pub fn a_seeded_local_generator_is_no_generator_type() -> u32 {
    let mut generator = rand10::rngs::StdRng::seed_from_u64(7);
    generator.random_range(0..9)
}

pub fn the_other_locked_versions_are_loaded() {
    fn rand_core_10<R: rand_core10::Rng>() {}
    let _ = std::any::type_name::<getrandom02::Error>();
    let _ = std::any::type_name::<getrandom03::Error>();
    let _ = rand09::rngs::StdRng::seed_from_u64;
    rand_core_10::<rand10::rngs::StdRng>();
}

/// Pass controls of the name proxies: a local type, an enum variant and a binding that carry the name of a
/// generator type are other items, so the set of generator types, which is read by definition path, does not
/// hold them.
pub mod name_proxies {
    pub struct SysRng;
    pub struct OsRng;

    pub enum Variants {
        OsRng,
        SysRng(u8),
    }

    pub fn uses() {
        let _local = SysRng;
        let _other = OsRng;
        let _variant = Variants::SysRng(1);
        let _unit = Variants::OsRng;
    }

    pub mod bindings {
        #[allow(non_snake_case, reason = "the binding carries the name of a generator type on purpose")]
        pub fn named(SysRng: u8) -> u8 {
            let OsRng = SysRng;
            OsRng
        }
    }
}

pub struct Old;

impl rand_core06::RngCore for Old { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}

    fn try_fill_bytes(&mut self, _destination: &mut [u8]) -> Result<(), rand_core06::Error> {
        Ok(())
    }
}

pub struct Fallible;

impl rand_core10::TryRng for Fallible { //~ RAND
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
    }

    fn try_fill_bytes(&mut self, _destination: &mut [u8]) -> Result<(), Self::Error> {
        Ok(())
    }
}

pub struct Seeded;

impl rand09::SeedableRng for Seeded { //~ RAND
    type Seed = [u8; 4];

    fn from_seed(_seed: Self::Seed) -> Self {
        Self
    }
}

pub struct Mine;

impl rand09::RngCore for Mine { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}

/// The spellings of an implementation of clause (c): the resolved trait and the named self type decide,
/// whatever the path, the alias, the nesting or the macro that wrote the header.
pub mod c1_spellings {
    use rand09::RngCore as Random;

    pub struct Aliased;

    impl Random for Aliased { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}

    pub struct Wrapper<T>(pub T);

    impl<T> rand09::RngCore for Wrapper<T> { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}

    pub struct Rooted;

    impl ::rand09::RngCore for Rooted { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}

    pub mod reexport {
        pub use rand09::RngCore;
    }

    pub struct Reexported;

    impl reexport::RngCore for Reexported { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}

    pub mod nested {
        pub mod deeper {
            pub struct Deep;

            impl rand09::RngCore for Deep { //~ RAND
            fn next_u32(&mut self) -> u32 {
                0
            }

            fn next_u64(&mut self) -> u64 {
                0
            }

            fn fill_bytes(&mut self, _destination: &mut [u8]) {}
        }
        }
    }

    pub fn in_a_function() {
        struct Local;

        impl rand09::RngCore for Local { //~ RAND
        fn next_u32(&mut self) -> u32 {
            0
        }

        fn next_u64(&mut self) -> u64 {
            0
        }

        fn fill_bytes(&mut self, _destination: &mut [u8]) {}
    }
    }

    pub struct Referenced;

    impl rand09::RngCore for &Referenced { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}

    macro_rules! by_trait_fragment {
        ($tr:path, $t:ty) => {
            impl $tr for $t {
                fn next_u32(&mut self) -> u32 {
                    0
                }

                fn next_u64(&mut self) -> u64 {
                    0
                }

                fn fill_bytes(&mut self, _destination: &mut [u8]) {}
            }
        };
    }

    pub struct ByFragment;

    by_trait_fragment!(rand09::RngCore, ByFragment); //~ RAND

    /// Not implementations: a bound, a returned `impl`, a `dyn` parameter, an inherent block and another trait.
    pub fn argument(_source: impl rand09::RngCore) {}

    pub fn returned() -> impl rand09::CryptoRng {
        use rand09::SeedableRng as _;
        rand09::rngs::StdRng::seed_from_u64(1)
    }

    pub fn dynamic(_source: &mut dyn rand09::RngCore) {}

    pub trait Marker {}

    impl<T: rand09::RngCore> Marker for T {}

    impl Wrapper<u8> {}

    impl Clone for Referenced {
        fn clone(&self) -> Self {
            Self
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_test_module_holds_no_generator_either() {
        let _generator = rand09::rngs::OsRng; //~ RAND
    }
}

#[cfg(test)]
mod only_tests;

fn main() {}
