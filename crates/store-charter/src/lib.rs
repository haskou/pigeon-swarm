// SPDX-License-Identifier: AGPL-3.0-only
//! The store charter: the one argument of the raw constructors of
//! `pigeon_crypto::identity_records::device_list::reload::StoredRevocations`
//! and `StoredReloadState` (ADR 0011 section 2.6.7).
//!
//! A crate builds one of those sets from stored rows only while it can name
//! [`StoreCharter`], and only `pigeon-crypto` and `pigeon-store` may depend on
//! this crate (ADR 0004 section 3). The type has a private field and
//! implements no trait, so a value exists only through [`StoreCharter::mint`],
//! and no constructor trait (`Default`, `Clone`, `From`) can be reached by
//! inference from a crate without the edge.

#![cfg_attr(not(test), no_std)]
#![deny(clippy::pub_use, unreachable_pub)]

/// The proof that the caller reads the stored rows of a contact: held only by
/// the crates that depend on this leaf.
///
/// It carries nothing and has no derive or trait impl on purpose; a new impl
/// would open the constructors to every crate that sees the type through
/// inference.
pub struct StoreCharter(());

impl StoreCharter {
    /// The one constructor of a charter, callable only where this crate is a
    /// dependency (ADR 0004 section 3).
    #[must_use]
    pub const fn mint() -> Self {
        Self(())
    }
}

#[cfg(test)]
mod tests {
    use super::StoreCharter;

    #[test]
    fn a_minted_charter_carries_nothing() {
        // The charter is a compile-time proof only: no byte of state can ride
        // along with it into a constructor.
        assert_eq!(core::mem::size_of_val(&StoreCharter::mint()), 0);
    }
}
