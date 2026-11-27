// SPDX-License-Identifier: AGPL-3.0-only
//! The package half of a draw row and of a generator implementation row: the file, the owner path and the
//! implementation of the rows of `pigeon-crypto` `src/random.rs`, in a package that has no row.

use rand09::RngCore;

pub fn fill(_buffer: &mut [u8]) {
    let _generator = rand09::rngs::OsRng; //~ RAND
}

pub struct AbortingRng;

impl RngCore for AbortingRng { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}
