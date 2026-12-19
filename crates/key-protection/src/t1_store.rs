// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 store of this target as one opaque value (ADR 0008 section 2.3 rule
//! 5 (a), ADR 0028 section 2.5.5).
//!
//! A dependent holds a [`T1Store`] and gives it to the operations of this crate
//! through [`crate::ports::Ports`]; it never gets the factor source out of it.
//! The one call a dependent makes on the store itself is
//! [`T1Store::remove_profile`], which runs the removal of a profile with the
//! store this value holds. The charter that makes the source is minted here and
//! nowhere else.

use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::{
    keystore::{FactorSource, os_keychain_source},
    profile_lock::ProfileLock,
};
use pigeon_store::{
    error::StoreError,
    key_files::{KeyFiles, ProfileRemoved},
};

/// The T1 store of a profile: the adapter of this target, or in a test a
/// double. It has no `Serialize`, `Display` or `Clone` and hands out no
/// reference to the store it holds.
pub struct T1Store {
    source: Box<dyn FactorSource>,
}

impl T1Store {
    /// The T1 store of this target (ADR 0008 section 2.3 rule 5 (a)). No I/O.
    #[must_use]
    pub fn of_this_target() -> Self {
        Self {
            source: Box::new(os_keychain_source(&KeyProtectionCharter::mint())),
        }
    }

    /// A T1 store of a test over `source`, a double made through the seal
    /// opening of `pigeon-platform`.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn for_a_test(source: Box<dyn FactorSource>) -> Self {
        Self { source }
    }

    /// The factor source of this value, for the operations of this crate.
    pub(crate) fn source(&self) -> &dyn FactorSource {
        self.source.as_ref()
    }

    /// Removes the profile of `files` under `lock`: its database, key file and
    /// locators, then its T1 item through the store of this value, in the order
    /// of `KeyFiles::remove_profile`.
    ///
    /// # Errors
    /// As `KeyFiles::remove_profile`.
    pub fn remove_profile(
        &self,
        files: &KeyFiles<'_>,
        lock: &mut ProfileLock,
    ) -> Result<ProfileRemoved, StoreError> {
        files.remove_profile(lock, self.source())
    }
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use pigeon_platform::keystore::FactorKind;

    use super::*;
    use crate::test_support::UnitKeyStore;

    /// Fails to build when `$type` implements `$trait`: the blanket
    /// implementation and the one for `$trait` both apply to such a type, so the
    /// path is ambiguous. The compiler answers, not a reading of the source.
    macro_rules! assert_not_impl {
        ($type:ty, $trait:path) => {
            const _: fn() = || {
                trait AmbiguousIfImplemented<Marker> {
                    fn probe() {}
                }
                impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
                impl<T: ?Sized + $trait> AmbiguousIfImplemented<u8> for T {}
                let _ = <$type as AmbiguousIfImplemented<_>>::probe;
            };
        };
    }

    assert_not_impl!(T1Store, serde::Serialize);
    assert_not_impl!(T1Store, fmt::Display);
    assert_not_impl!(T1Store, fmt::Debug);
    assert_not_impl!(T1Store, Clone);

    /// The one field is the boxed source: a new field or another field type does
    /// not compile.
    const _: fn(T1Store) -> Box<dyn FactorSource> = |T1Store { source }| source;

    #[test]
    fn a_store_of_a_test_answers_through_the_source_it_holds() {
        let store = T1Store::for_a_test(Box::new(UnitKeyStore));

        assert_eq!(store.source().kind(), FactorKind::OsKeychain);
    }

    #[test]
    fn the_store_of_this_target_is_of_the_os_keychain_kind() {
        let store = T1Store::of_this_target();

        assert_eq!(store.source().kind(), FactorKind::OsKeychain);
    }
}
