// SPDX-License-Identifier: AGPL-3.0-only
//! What is refused before the chip makes a key, and the hybrid kind in the
//! other entry points of the factor modes.

use pigeon_platform::keystore::{FactorKind, TemporaryReason};

use super::tests::{
    PASSWORD, Profile, SEED, SET_UPS, create_new, environment, for_set, move_onto_a_new_key,
    password_only_profile,
};
use super::*;
use crate::clock::tests::clock_at_millis;
use crate::factor::FactorError;
use crate::factor::test_chip::{HYBRID, TestChip};
use crate::kdf::RamPolicy;
use crate::local_protection::UpgradeGate;
use crate::local_protection::database_key::create_database_key;
use crate::local_protection::factor_modes::{
    FactorAccess, create_with_factor_ungated, unlock_with_factor_ungated,
};

const WRONG_ADAPTER: Option<LocalProtectionError> = Some(LocalProtectionError::Factor(
    FactorError::Temporary(TemporaryReason::WrongAdapter),
));

fn seed() -> Seed {
    Seed::from_provisioning(SEED).expect("canonical")
}

#[test]
fn a_password_not_built_for_a_new_wrap_makes_no_key() {
    let (gate, chip) = (UpgradeGate::new(), TestChip::good());
    let unchecked = Password::for_unlock(PASSWORD).expect("a valid test password");
    let clock = clock_at_millis(1_792_800_000_000);
    let created = create_with_new_hardware_key_ungated(
        &unchecked,
        &chip,
        &seed(),
        &clock,
        &environment(&gate),
    );
    assert_eq!(created.err(), Some(LocalProtectionError::PasswordNotForSet));
    let profile = password_only_profile();
    let moved = rewrap_onto_new_hardware_key_ungated(
        &profile.wrap,
        &profile.database_key,
        &unchecked,
        &chip,
        &environment(&gate),
    );
    assert_eq!(moved.err(), Some(LocalProtectionError::PasswordNotForSet));
    assert_eq!(chip.calls(), (0, 0));
}

#[test]
fn a_source_of_a_kind_that_is_not_hybrid_makes_no_key() {
    for kind in [
        FactorKind::WindowsTpm,
        FactorKind::WindowsTpmRsa,
        FactorKind::LinuxTpm,
        FactorKind::OsKeychain,
        FactorKind::None,
    ] {
        for (name, set_up) in SET_UPS {
            let chip = TestChip::good().of_kind(kind);
            assert_eq!(set_up(&chip).err(), WRONG_ADAPTER, "{name}, {kind:?}");
            assert_eq!(chip.calls(), (0, 0), "{name}, {kind:?}");
        }
    }
}

#[test]
fn a_wrong_password_moves_nothing_and_makes_no_key() {
    let (gate, chip) = (UpgradeGate::new(), TestChip::good());
    let profile = password_only_profile();
    let typo = Password::for_set("a hardware key passwort").expect("a valid test password");
    let moved = rewrap_onto_new_hardware_key_ungated(
        &profile.wrap,
        &profile.database_key,
        &typo,
        &chip,
        &environment(&gate),
    );
    assert_eq!(
        moved.err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
    assert_eq!(chip.calls(), (0, 0));
}

#[test]
fn a_database_key_of_another_root_key_moves_nothing_and_makes_no_key() {
    let chip = TestChip::good();
    let mut profile = password_only_profile();
    profile.database_key = password_only_profile().database_key;
    let moved = move_onto_a_new_key(&profile, &chip);
    assert_eq!(
        moved.err(),
        Some(LocalProtectionError::DatabaseKeyOfAnotherRootKey)
    );
    assert_eq!(chip.calls(), (0, 0));
}

/// Only a password-only profile is moved: one that has a hardware key already
/// keeps it.
#[test]
fn a_profile_that_already_has_a_hardware_key_is_not_moved() {
    let stored = create_new(&TestChip::good()).expect("a set-up");
    let (_, database_key) = create_database_key(&stored.root_key).expect("a database key");
    let profile = Profile {
        root_key: stored.root_key,
        wrap: stored.wrap,
        database_key,
    };
    let chip = TestChip::good();
    let moved = move_onto_a_new_key(&profile, &chip);
    assert_eq!(
        moved.err(),
        Some(LocalProtectionError::InputsDoNotMatchMode)
    );
    assert_eq!(chip.calls(), (0, 0));
}

/// `create_with_factor` takes a locator the caller brings, so it could wrap a
/// new root key under a planted key: a hybrid kind is refused there with nothing
/// asked, with and without a password, while the same key still opens its wrap.
#[test]
fn a_hybrid_key_that_exists_already_never_gets_a_new_root_key() {
    let stored = create_new(&TestChip::good()).expect("a set-up");
    let password = for_set();
    for password in [Some(&password), None] {
        let (gate, chip) = (UpgradeGate::new(), TestChip::good().claiming_presence());
        let created = create_with_factor_ungated(
            password,
            FactorAccess::new(&chip, &stored.locator),
            &seed(),
            &clock_at_millis(1_792_800_000_000),
            &environment(&gate),
        );
        assert_eq!(created.err(), Some(LocalProtectionError::ModeNotAllowed));
        assert_eq!(chip.calls(), (0, 0));
    }
}

/// Without a password nothing opens, whatever presence the adapter claims, and
/// the chip is not asked for a result.
#[test]
fn a_hybrid_wrap_never_opens_without_its_password() {
    let stored = create_new(&TestChip::good()).expect("a set-up");
    let mut no_password = stored.wrap.clone();
    no_password.0.mode = crate::local_protection::mode::Mode::NoPassword;
    for (wrap, expected) in [
        (&stored.wrap, LocalProtectionError::InputsDoNotMatchMode),
        (&no_password, LocalProtectionError::ModeNotAllowed),
    ] {
        let (gate, chip) = (UpgradeGate::new(), TestChip::good().claiming_presence());
        let opened = unlock_with_factor_ungated(
            wrap,
            None,
            FactorAccess::new(&chip, &stored.locator),
            RamPolicy::Checked,
            &|| {},
            &environment(&gate),
        );
        assert_eq!(opened.err(), Some(expected));
        assert_eq!(chip.calls(), (0, 0));
    }
    assert_eq!(stored.wrap.factor_kind_id(), HYBRID.id());
}
