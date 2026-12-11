// SPDX-License-Identifier: AGPL-3.0-only
//! The node charter: the one argument of the node challenge nonce draw
//! `pigeon_crypto::random::node_challenge_nonce` (ADR 0013 row 12).
//!
//! A crate reaches the draw only while it can name [`NodeCharter`], and only
//! `pigeon-crypto` and `pigeon-node` may depend on this crate (ADR 0004
//! section 3). The type has a private field and implements no trait, so a
//! value exists only through [`NodeCharter::mint`], and no constructor trait
//! (`Default`, `Clone`, `From`) can be reached by inference from a crate
//! without the edge.

#![cfg_attr(not(test), no_std)]
#![deny(clippy::pub_use, unreachable_pub)]

/// The proof that the caller may draw a node challenge nonce: held only by the
/// crates that depend on this leaf.
///
/// It carries nothing and has no derive or trait impl on purpose; a new impl
/// would open the draw to every crate that sees the type through inference.
pub struct NodeCharter(());

impl NodeCharter {
    /// The one constructor of a charter, callable only where this crate is a
    /// dependency (ADR 0004 section 3).
    #[must_use]
    pub const fn mint() -> Self {
        Self(())
    }
}

#[cfg(test)]
mod tests {
    use super::NodeCharter;

    #[test]
    fn a_minted_charter_carries_nothing() {
        // The charter is a compile-time proof only: no byte of state can ride
        // along with it into the draw.
        assert_eq!(core::mem::size_of_val(&NodeCharter::mint()), 0);
    }
}
