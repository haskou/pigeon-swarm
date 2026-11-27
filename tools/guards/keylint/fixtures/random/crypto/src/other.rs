// SPDX-License-Identifier: AGPL-3.0-only
//! Clause (c): a generator pair of a name an approved file holds, in another file (c2), a generator
//! through a local macro (c3) and one through `include!` (c3, reported in the included file).

pub struct AbortingRng;

impl rand09::RngCore for AbortingRng { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}

macro_rules! generator {
    ($name:ident) => {
        pub struct $name;

        impl rand09::RngCore for $name {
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

generator!(ThroughAMacro); //~ RAND

include!("other/included.rs");
