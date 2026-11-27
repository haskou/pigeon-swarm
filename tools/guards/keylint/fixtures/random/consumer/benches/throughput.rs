// SPDX-License-Identifier: AGPL-3.0-only
//! A benchmark is a unit like any other: an implementation of a generator trait in it is refused.

struct Bench;

impl rand09::CryptoRng for Bench {} //~ RAND

impl rand09::RngCore for Bench { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}

fn main() {}
