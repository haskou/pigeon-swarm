// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection charter: the last argument of every function that
//! creates, opens or re-wraps a root key, hands out the root key of an unlocked
//! key file, edits the attempt list of a profile or makes the T1 store of this
//! target (ADR 0004 section 13.3, ADR 0008 section 2.3 rule 5 (a)).
//!
//! A crate calls those functions only while it can name [`KeyProtectionCharter`],
//! and only `pigeon-crypto`, `pigeon-platform`, `pigeon-store` and
//! `pigeon-key-protection` may depend on this crate. The type has a private
//! field and implements no trait, so no constructor trait (`Default`, `Clone`,
//! `From`) is reachable by inference. A value exists only through
//! `KeyProtectionCharter::mint`, which exists only under the feature `mint`
//! (and in the unit tests of this crate), and `pigeon-key-protection` is the
//! one crate that turns it on in a product build.

#![cfg_attr(not(test), no_std)]
#![deny(clippy::pub_use, unreachable_pub)]

/// The proof that the caller is the key protection of a profile: held only by
/// the crates that depend on this leaf, made only where `mint` is enabled.
///
/// It carries nothing and has no derive or trait impl on purpose; a new impl
/// would open the callees to every crate that sees the type through
/// inference.
pub struct KeyProtectionCharter(());

#[cfg(any(test, feature = "mint"))]
impl KeyProtectionCharter {
    /// The one constructor of a charter. Not a `const fn`, so no static or
    /// constant charter exists to lend for the life of the process.
    #[must_use]
    pub fn mint() -> Self {
        Self(())
    }
}

#[cfg(test)]
mod tests {
    use super::KeyProtectionCharter;

    #[test]
    fn a_minted_charter_carries_nothing() {
        // The charter is a compile-time proof only: no byte of state can ride
        // along with it into a callee.
        assert_eq!(core::mem::size_of_val(&KeyProtectionCharter::mint()), 0);
    }
}
