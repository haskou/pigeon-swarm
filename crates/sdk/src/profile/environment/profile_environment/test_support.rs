// SPDX-License-Identifier: AGPL-3.0-only
//! The options of a [`ProfileEnvironment`] that only tests have: the test
//! Argon2id cost (ADR 0002 section 2.3) and the choice of the T1 store (ADR 0008
//! section 2.13 rule (a)). The module exists only with the `test-support`
//! feature, and the product-artifact check knows it by name, so a product build
//! has one store and no way to make it absent. The last call that names a store
//! wins.

use pigeon_key_protection::{
    security_chip::SecurityChip,
    t1_store::T1Store,
    test_support::{UnitKeyStore, chip::NoChip},
};

use super::ProfileEnvironment;
use crate::profile::environment::{KeyStoreOf, KeyStores};

/// A T1 store and a security chip that answer `Absent` and refuse every other
/// call as temporary.
fn absent_key_store() -> KeyStores {
    KeyStores {
        os_keychain: T1Store::for_a_test(Box::new(UnitKeyStore)),
        security_chip: SecurityChip::for_a_test(Box::new(NoChip)),
    }
}

impl ProfileEnvironment {
    /// This environment at the test Argon2id cost and without a key store
    /// ([`ProfileEnvironment::without_key_store`]); a profile opened or created
    /// in it keeps both for its whole life. The derivation is the real
    /// Argon2id. No product build has this method (ADR 0002 section 2.3).
    #[inline(never)]
    #[must_use]
    pub fn test_cost(self) -> Self {
        Self(
            self.0
                .with_kdf_cost(pigeon_crypto::kdf::cost::test_cost::policy())
                .with_key_store(KeyStoreOf(absent_key_store)),
        )
    }

    /// This environment without a key store, at the same Argon2id cost: the T1
    /// store and the security chip are absent, so a new profile is protected by its password
    /// alone and leaves no item in the credential store of the user.
    #[inline(never)]
    #[must_use]
    pub fn without_key_store(self) -> Self {
        Self(self.0.with_key_store(KeyStoreOf(absent_key_store)))
    }

    /// This environment with the key store of this computer, at the same
    /// Argon2id cost: for a test whose subject is that store. A new profile puts
    /// an item in it.
    #[inline(never)]
    #[must_use]
    pub fn with_real_key_store(self) -> Self {
        Self(self.0.with_key_store(KeyStoreOf::THIS_TARGET))
    }
}
