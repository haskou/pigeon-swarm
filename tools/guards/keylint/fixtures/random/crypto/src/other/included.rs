// SPDX-License-Identifier: AGPL-3.0-only
pub struct ThroughInclude;

impl rand09::RngCore for ThroughInclude { //~ RAND
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {}
}
