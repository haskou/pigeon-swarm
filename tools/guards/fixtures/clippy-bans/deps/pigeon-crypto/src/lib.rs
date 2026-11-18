// SPDX-License-Identifier: AGPL-3.0-only
//! Stub of `pigeon-crypto` for the fixture member `bans` (PS-774): the path of
//! `random::node_challenge_nonce`, with a fixed body (never run).

/// The random functions of the real crate that a ban entry names.
pub mod random {
    /// The challenge nonce draw of ADR 0013 row 12.
    #[must_use]
    pub fn node_challenge_nonce() -> [u8; 32] {
        [0; 32]
    }
}
