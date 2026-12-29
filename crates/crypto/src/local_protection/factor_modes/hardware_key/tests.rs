// SPDX-License-Identifier: AGPL-3.0-only
//! What the tests of this module share: the set-up of a hybrid hardware key,
//! for a new and for an existing root key, with a chip that computes real P-256
//! and real ML-KEM-1024 results and with real Argon2id at the test cost,
//! HKDF-SHA-256 and AES-256-GCM. The memory probe and the clocks are platform
//! readings with fixed values.

use std::sync::LazyLock;

use pigeon_platform::monotonic::ManualMonotonicClock;

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::kdf::cost::test_cost;
use crate::kdf::{RamPolicy, UnlockBudget};
use crate::local_protection::database_key::create_database_key;
use crate::local_protection::engine::{self, Secrets, kind_none};
use crate::local_protection::factor_modes::{FactorAccess, unlock_with_factor_ungated};
use crate::local_protection::{PasswordRule, UpgradeGate};
use crate::mothers::doubles::UnknownMemory;

pub(super) const PASSWORD: &str = "a hardware key password";
pub(super) const SEED: &[u8; 64] =
    b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";

/// A clock that never moves.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

pub(super) fn environment(gate: &UpgradeGate) -> UnlockEnvironment<'_> {
    UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &UnknownMemory,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: gate,
        kdf_cost: test_cost::policy(),
    }
}

pub(super) fn for_set() -> Password {
    Password::for_set(PASSWORD).expect("a valid test password")
}

/// What a set-up gives the caller to store.
pub(super) struct Stored {
    pub(super) root_key: RootKey,
    pub(super) wrap: WrappedRootKey,
    pub(super) locator: KeyLocator,
}

/// The set-up of a new root key.
pub(super) fn create_new(chip: &dyn FactorSource) -> Result<Stored, LocalProtectionError> {
    let gate = UpgradeGate::new();
    let seed = Seed::from_provisioning(SEED).expect("canonical");
    create_with_new_hardware_key_ungated(
        &for_set(),
        chip,
        &seed,
        &clock_at_millis(1_792_800_000_000),
        &environment(&gate),
    )
    .map(|(root_key, wrap, _, locator)| Stored {
        root_key,
        wrap,
        locator,
    })
}

/// A password-only profile: what the link of a new device starts from.
pub(super) struct Profile {
    pub(super) root_key: RootKey,
    pub(super) wrap: WrappedRootKey,
    pub(super) database_key: WrappedDatabaseKey,
}

pub(super) fn password_only_profile() -> Profile {
    let gate = UpgradeGate::new();
    let password = for_set();
    let secrets = Secrets::PasswordOnly {
        password: &password,
    };
    let (root_key, wrap) =
        engine::create(&secrets, kind_none(), &environment(&gate)).expect("a password-only wrap");
    let (_, database_key) = create_database_key(&root_key).expect("a database key");
    Profile {
        root_key,
        wrap,
        database_key,
    }
}

pub(super) fn move_onto_a_new_key(
    profile: &Profile,
    chip: &dyn FactorSource,
) -> Result<ExistingRootKeyHardwareWrap, LocalProtectionError> {
    let gate = UpgradeGate::new();
    rewrap_onto_new_hardware_key_ungated(
        &profile.wrap,
        &profile.database_key,
        &for_set(),
        chip,
        &environment(&gate),
    )
}

/// The set-up of an existing root key.
pub(super) fn create_for_existing(chip: &dyn FactorSource) -> Result<Stored, LocalProtectionError> {
    let profile = password_only_profile();
    let moved = move_onto_a_new_key(&profile, chip)?;
    Ok(Stored {
        root_key: profile.root_key,
        wrap: moved.wrap().clone(),
        locator: moved.locator().clone(),
    })
}

/// The two set-ups, by name.
pub(super) type SetUp = fn(&dyn FactorSource) -> Result<Stored, LocalProtectionError>;
pub(super) const SET_UPS: [(&str, SetUp); 2] = [
    ("new root key", create_new),
    ("existing root key", create_for_existing),
];

/// The root key that `password`, the key `locator` names and `chip` open.
pub(super) fn open(
    wrap: &WrappedRootKey,
    password: &str,
    chip: &dyn FactorSource,
    locator: &KeyLocator,
) -> Result<RootKey, LocalProtectionError> {
    let gate = UpgradeGate::new();
    let password = Password::for_unlock(password).expect("a valid test password");
    unlock_with_factor_ungated(
        wrap,
        Some(&password),
        FactorAccess::new(chip, locator),
        RamPolicy::Checked,
        &|| {},
        &environment(&gate),
    )
    .map(|unlocked| unlocked.into_parts_ungated().0)
}
