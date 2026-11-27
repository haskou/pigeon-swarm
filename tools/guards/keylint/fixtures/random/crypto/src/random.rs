// SPDX-License-Identifier: AGPL-3.0-only
//! The draw path of the crypto row: `fill` and the `try_fill` of `OperatingSystem` may hold an
//! `OsRng`, everything else of this file may not. Unmarked lines of the two functions are the pass
//! controls: the written type, a closure that holds the generator and `UnwrapErr<OsRng>`. The lines
//! marked `//~ RAND` are behind `cfg(test)`: a nested function item of a draw function (E25), a `SysRng`
//! in an `OsRng` row (E26), a second function of the file (E27), a second `AbortingRng` pair (c2), the
//! approved self type with another trait and the approved trait with another self type.
//! The signature of `fill` names an `OsRng` under `cfg(test)` and is marked too: a draw function's signature
//! is judged with the full set of generator types, so a row's generator is allowed in the body only (E28).

use rand09::{CryptoRng, RngCore, TryRngCore as _};

trait EntropySource {
    fn try_fill(&mut self, buffer: &mut [u8]) -> Result<(), ()>;
}

struct OperatingSystem;

impl EntropySource for OperatingSystem {
    fn try_fill(&mut self, buffer: &mut [u8]) -> Result<(), ()> {
        let mut source: rand09::rngs::OsRng = rand09::rngs::OsRng;
        let mut closure = |bytes: &mut [u8]| source.try_fill_bytes(bytes);
        closure(buffer).map_err(|_| ())
    }
}

pub fn fill(buffer: &mut [u8], #[cfg(test)] _held: Option<&rand09::rngs::OsRng>) { //~ RAND
    #[cfg(test)]
    fn nested() { let _generator = rand09::rngs::OsRng; } //~ RAND
    let mut source: rand09::rngs::OsRng = rand09::rngs::OsRng;
    let mut wrapped = rand09::rngs::OsRng.unwrap_err();
    wrapped.fill_bytes(&mut []);
    #[cfg(test)]
    let _system = rand10::rngs::SysRng; //~ RAND
    if source.try_fill_bytes(buffer).is_err() {
        std::process::abort();
    }
    #[cfg(test)]
    nested();
}

#[cfg(test)]
pub fn a_second_function_of_the_draw_file() {
    let _generator = rand09::rngs::OsRng; //~ RAND
}

pub fn through_the_entropy_source() -> Result<(), ()> {
    OperatingSystem.try_fill(&mut [0; 4])
}

pub struct AbortingRng;

impl RngCore for AbortingRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        let _ = OperatingSystem.try_fill(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        let _ = OperatingSystem.try_fill(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, destination: &mut [u8]) {
        let _ = OperatingSystem.try_fill(destination);
    }
}

impl CryptoRng for AbortingRng {}

/// The second `AbortingRng` pair of this file: clause (c) refuses it (c2).
#[cfg(test)]
pub mod twin {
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
}

/// The trait half of clause (c): the approved file and the approved self type, another generator trait.
#[cfg(test)]
pub mod other_trait {
    pub struct AbortingRng;

    impl rand_core10::TryRng for AbortingRng { //~ RAND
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
}

/// The self half of clause (c): the approved file and the approved trait, another self type.
#[cfg(test)]
pub mod other_self {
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
}
