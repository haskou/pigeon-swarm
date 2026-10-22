// SPDX-License-Identifier: AGPL-3.0-only
//! Where challenge nonces come from.
//!
//! A challenge nonce must be unpredictable, so it is drawn straight from the
//! operating-system random source (`rand`'s `SysRng`), never from a
//! user-space generator such as `rand::rng()` or `rand::random()` (ADR 0001
//! rule 9). Reading that source can fail, and a node must then refuse to issue
//! a challenge instead of panicking or issuing a weak one; the port returns
//! the failure so the caller can do that and so a test can inject one.

use pigeon_proto::challenge::CHALLENGE_NONCE_BYTES;
use rand::{TryRng as _, rngs::SysRng};

/// The random source failed. Carries no bytes and no source detail that could
/// reveal state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the operating-system random source failed")]
pub struct NonceSourceError;

/// Port: fills a buffer with unpredictable bytes.
pub trait NonceSource: Send + Sync {
    /// Fills `bytes` with fresh random bytes.
    ///
    /// # Errors
    /// [`NonceSourceError`] when the source cannot deliver; `bytes` must then
    /// be treated as unset.
    fn fill(&self, bytes: &mut [u8; CHALLENGE_NONCE_BYTES]) -> Result<(), NonceSourceError>;
}

/// The operating-system random source.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemNonceSource;

impl NonceSource for SystemNonceSource {
    fn fill(&self, bytes: &mut [u8; CHALLENGE_NONCE_BYTES]) -> Result<(), NonceSourceError> {
        SysRng.try_fill_bytes(bytes).map_err(|_| NonceSourceError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_source_fills_the_buffer_with_different_bytes_each_time() {
        let mut first = [0_u8; CHALLENGE_NONCE_BYTES];
        let mut second = [0_u8; CHALLENGE_NONCE_BYTES];
        SystemNonceSource.fill(&mut first).unwrap();
        SystemNonceSource.fill(&mut second).unwrap();
        assert_ne!(first, [0; CHALLENGE_NONCE_BYTES]);
        assert_ne!(first, second);
    }
}
