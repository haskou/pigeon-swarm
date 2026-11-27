// SPDX-License-Identifier: AGPL-3.0-only
//! A stand-in generator of a lint negative control: two approved implementations (`RNG_IMPL_SITES`).

use core::convert::Infallible;
use rand_core10::{TryCryptoRng, TryRng};

struct Zeros;

impl TryRng for Zeros {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        destination.fill(0);
        Ok(())
    }
}

impl TryCryptoRng for Zeros {}

fn main() {
    let _ = Zeros.try_next_u32();
}
