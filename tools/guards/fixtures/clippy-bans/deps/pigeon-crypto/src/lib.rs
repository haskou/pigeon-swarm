// SPDX-License-Identifier: AGPL-3.0-only
//! Stub of `pigeon-crypto` for the fixture members `bans` (PS-774) and `new-device` (PS-778): the path of
//! `random::node_challenge_nonce`, with a fixed body (never run), and the path of `seed::Seed`, a type
//! with no content.

/// The random functions of the real crate that a ban entry names.
pub mod random {
    /// The challenge nonce draw of ADR 0013 row 12.
    #[must_use]
    pub fn node_challenge_nonce() -> [u8; 32] {
        [0; 32]
    }
}

/// The account seed path that the new-device ban block names (ADR 0004 section 12 decision 4).
pub mod seed {
    /// The account seed; the stub has no content.
    pub struct Seed;
}
