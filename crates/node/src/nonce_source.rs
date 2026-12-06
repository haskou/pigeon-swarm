// SPDX-License-Identifier: AGPL-3.0-only
//! Where challenge nonces come from.
//!
//! A challenge nonce must be unpredictable, so it is drawn through
//! `pigeon_crypto::random::node_challenge_nonce`: the operating-system random
//! source on the one aborting draw path of `pigeon-crypto` (ADR 0013 section
//! 3.6 and row 12), never from a user-space generator. When that source fails
//! the process aborts with one fixed line, so the node never issues a weak
//! challenge and never goes on after a failed draw. The port still returns an
//! error, so a test can inject a source that fails or repeats.
//!
//! This file holds the one reviewed call of `node_challenge_nonce`: every other
//! call in the workspace is a `clippy::disallowed_methods` error (the shared
//! list `tools/guards/clippy-bans.toml`), and its `expect` is the one row of
//! `tools/guards/keylint/suppression-sites.txt` for this file.

use pigeon_proto::challenge::CHALLENGE_NONCE_BYTES;

/// The random source failed. Only a source injected by a test can return it:
/// the system source aborts the process instead (ADR 0013 section 3.6). Carries
/// no bytes and no source detail that could reveal state.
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
        #[expect(
            clippy::disallowed_methods,
            reason = "the one call of the challenge nonce draw: the aborting path of pigeon-crypto (ADR 0013 section 3.6, row 12)"
        )]
        let nonce = pigeon_crypto::random::node_challenge_nonce();
        *bytes = nonce;
        Ok(())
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
