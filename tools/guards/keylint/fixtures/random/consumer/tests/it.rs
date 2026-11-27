// SPDX-License-Identifier: AGPL-3.0-only
//! E24: an integration test is a unit like any other; it cannot hold a generator.

#[test]
fn a_test_target_holds_no_generator() {
    let _generator = rand09::rngs::OsRng; //~ RAND
}

struct Fake;

impl rand09::RngCore for Fake { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}
