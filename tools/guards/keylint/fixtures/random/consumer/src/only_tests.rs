// SPDX-License-Identifier: AGPL-3.0-only
//! A file that is test code as a whole (`#![cfg(test)]`): the unit of the tests judges it.
#![cfg(test)]

pub struct FakeOnlyTests;

impl rand09::RngCore for FakeOnlyTests { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}
