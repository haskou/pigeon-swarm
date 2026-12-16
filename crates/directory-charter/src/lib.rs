// SPDX-License-Identifier: AGPL-3.0-only
//! The directory charter: the one argument of
//! `pigeon_crypto::identity_records::fetched::FetchedDeviceList::from_node`,
//! the constructor of the `DeviceList` bytes a node served for rule R3 (ADR
//! 0011 section 2.6.5).
//!
//! A crate makes a fetched list only while it can name [`DirectoryCharter`],
//! and only `pigeon-crypto` and `pigeon-directory` may depend on this crate
//! (ADR 0004 section 3). The type has a private field and implements no trait,
//! so a value exists only through [`DirectoryCharter::mint`], and no
//! constructor trait (`Default`, `Clone`, `From`) can be reached by inference
//! from a crate without the edge.

#![cfg_attr(not(test), no_std)]
#![deny(clippy::pub_use, unreachable_pub)]

/// The proof that the caller fetches a device list from a node for rule R3:
/// held only by the crates that depend on this leaf.
///
/// It carries nothing and has no derive or trait impl on purpose; a new impl
/// would open the constructor to every crate that sees the type through
/// inference.
pub struct DirectoryCharter(());

impl DirectoryCharter {
    /// The one constructor of a charter, callable only where this crate is a
    /// dependency (ADR 0004 section 3).
    #[must_use]
    pub const fn mint() -> Self {
        Self(())
    }
}

#[cfg(test)]
mod tests {
    use super::DirectoryCharter;

    #[test]
    fn a_minted_charter_carries_nothing() {
        // The charter is a compile-time proof only: no byte of state can ride
        // along with it into the constructor.
        assert_eq!(core::mem::size_of_val(&DirectoryCharter::mint()), 0);
    }
}
