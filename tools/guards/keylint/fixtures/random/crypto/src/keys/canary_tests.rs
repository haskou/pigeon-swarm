// SPDX-License-Identifier: AGPL-3.0-only
//! A test double of a unit-test module, a row of `RNG_IMPL_SITES`: it replays fixed bytes and holds no
//! generator type, so it is a pass control of clause (c) in the unit of the library tests.

use rand09::{CryptoRng, RngCore};

struct AcvpRandomness {
    bytes: Vec<u8>,
    drawn: usize,
}

impl RngCore for AcvpRandomness {
    fn next_u32(&mut self) -> u32 {
        let byte = self.bytes.get(self.drawn).copied().unwrap_or_default();
        self.drawn += 1;
        u32::from(byte)
    }

    fn next_u64(&mut self) -> u64 {
        u64::from(self.next_u32())
    }

    fn fill_bytes(&mut self, destination: &mut [u8]) {
        destination.fill(0);
    }
}

impl CryptoRng for AcvpRandomness {}

#[test]
fn replays_the_bytes() {
    let mut randomness = AcvpRandomness {
        bytes: vec![7],
        drawn: 0,
    };
    assert_eq!(randomness.next_u32(), 7);
}
