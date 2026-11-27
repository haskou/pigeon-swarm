// SPDX-License-Identifier: AGPL-3.0-only
//! The one-shot generator of the ML-DSA row: two approved implementations (`RNG_IMPL_SITES`).

use core::convert::Infallible;
use rand_core10::{TryCryptoRng, TryRng};

pub struct OneShotBlock(pub Option<[u8; 32]>);

impl TryRng for OneShotBlock {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        if let Some(block) = self.0.take() {
            destination.copy_from_slice(&block[..destination.len().min(32)]);
        }
        Ok(())
    }
}

impl TryCryptoRng for OneShotBlock {}
