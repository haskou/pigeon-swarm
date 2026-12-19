// SPDX-License-Identifier: AGPL-3.0-only
//! The listing grant (ADR 0028 section 2.2 rule 2, ADR 0025 LV15): minted by a
//! fresh password unlock or a typed seed, bound to the seed it read, good for
//! `MAX_LISTING_ATTEMPTS` units, and spent by value by the signer of own
//! lists, which refuses a unit of another account before it signs. Real keys,
//! real signatures; the password mint derives at the test cost.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::LazyLock;

use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_crypto::creation::begin;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::error::{LocalProtectionError, RecordError, SeedError};
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::observation::intended::ListIntent;
use pigeon_crypto::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use pigeon_crypto::identity_records::listing_grant::{
    ListingAct, ListingGrant, ListingUnit, MAX_LISTING_ATTEMPTS, TypedSeedGrantError,
};
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::kdf::{RamPolicy, UnlockBudget};
use pigeon_crypto::local_protection::seed_wrap::SealedSeed;
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, Unlocked, UpgradeGate, WrappedRootKey,
    create_password_only, unlock_password_only,
};
use pigeon_crypto::mothers::doubles::UnknownMemory;
use pigeon_crypto::mothers::{Account, provisioning_a, provisioning_b};
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::monotonic::ManualMonotonicClock;

/// A clock that never moves; no test of this file advances it.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

const PASSWORD: &str = "listing grant test password";

/// The plain typed form of a provisioning seed.
fn typed(seed: &[u8; 64]) -> &str {
    std::str::from_utf8(seed).expect("a seed is ASCII")
}

/// A key to list and the one-device set that lists it.
fn one_device() -> (DeviceAuthPublicKey, DeviceSet) {
    let key = DeviceAuthKey::generate_for_tests()
        .expect("random")
        .public_key()
        .expect("public key");
    let mut devices = DeviceSet::new();
    devices
        .add(DeviceId::new(1).expect("valid id"), key)
        .expect("added");
    (key, devices)
}

/// Signs version 2 listing `key`, spending `unit`, with the signer of `account`.
fn sign_with<A: ListingAct>(
    account: &Account,
    unit: ListingUnit<A>,
) -> Result<Vec<u8>, RecordError> {
    let (key, devices) = one_device();
    account
        .signer()
        .own_device_list(
            unit,
            2,
            &devices,
            &ListIntent {
                listed: Some(&key),
                revoked: &[],
            },
            &[],
        )
        .map(|intended| intended.without_exemption().into_bytes())
}

/// The environment of a password unlock at the test cost.
fn environment(gate: &UpgradeGate) -> UnlockEnvironment<'_> {
    UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: &UnknownMemory,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: gate,
        kdf_cost: test_cost::policy(),
    }
}

/// A new profile key: its root key and the wrap that unlocks it.
fn profile_key() -> (RootKey, WrappedRootKey) {
    let gate = UpgradeGate::new();
    create_password_only(
        &Password::for_set(PASSWORD).expect("password"),
        &environment(&gate),
        &KeyProtectionCharter::mint(),
    )
    .expect("a root key")
}

/// A fresh unlock of `wrapped`, as the confirmation of a password makes it.
fn unlock(wrapped: &WrappedRootKey) -> Unlocked {
    let gate = UpgradeGate::new();
    unlock_password_only(
        wrapped,
        &Password::for_unlock(PASSWORD).expect("password"),
        RamPolicy::Checked,
        &|| {},
        &environment(&gate),
        &KeyProtectionCharter::mint(),
    )
    .expect("unlocks")
}

/// The account id of the test account of `seed`, as a profile binds it.
fn bound(seed: &[u8; 64]) -> [u8; ACCOUNT_ID_LEN] {
    *Account::of(seed).keys().account_id().as_bytes()
}

#[test]
fn a_grant_gives_max_listing_attempts_units_then_none() {
    let (seed, mut grant) = ListingGrant::of_typed_seed(typed(provisioning_a())).expect("a seed");
    drop(seed);
    let account = Account::of(provisioning_a());
    for _ in 0..MAX_LISTING_ATTEMPTS {
        let unit = grant.take().expect("a unit is left");
        assert!(sign_with(&account, unit).is_ok());
    }
    assert!(grant.take().is_none(), "the grant is used up");
    assert!(grant.take().is_none(), "and stays used up");
    assert_eq!(MAX_LISTING_ATTEMPTS, 3);
}

#[test]
fn a_unit_of_another_account_signs_no_list() {
    let (_seed, mut grant) = ListingGrant::of_typed_seed(typed(provisioning_a())).expect("a seed");
    let other = Account::of(provisioning_b());
    let refused = sign_with(&other, grant.take().expect("a unit"));
    assert_eq!(refused, Err(RecordError::WrongAccount));
    let own = Account::of(provisioning_a());
    let bytes = sign_with(&own, grant.take().expect("a unit")).expect("the account's own unit");
    let list = VerifiedDeviceList::verify(&bytes, own.keys(), None).expect("verifies");
    assert_eq!(list.version(), 2);
}

#[test]
fn a_typed_seed_grant_is_bound_to_the_typed_seed() {
    let mut pending = begin().expect("begin");
    let displayed = pending
        .expose_for_display(str::to_owned)
        .expect("first display");
    let (seed, mut grant) = ListingGrant::of_typed_seed(&displayed).expect("the displayed seed");
    let identity = seed.identity().expect("identity");
    let identity_pq = seed.identity_pq().expect("pq identity");
    let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
    let (key, devices) = one_device();
    let own_list = signer
        .own_device_list(
            grant.take().expect("a unit"),
            2,
            &devices,
            &ListIntent {
                listed: Some(&key),
                revoked: &[],
            },
            &[],
        )
        .expect("the seed's own unit signs");
    VerifiedDeviceList::verify(own_list.without_exemption().bytes(), signer.keys(), None)
        .expect("verifies");
    let stranger = Account::of(provisioning_a());
    assert_eq!(
        sign_with(&stranger, grant.take().expect("a unit")),
        Err(RecordError::WrongAccount)
    );
}

#[test]
fn a_typo_in_the_typed_seed_mints_no_grant() {
    let mut pending = begin().expect("begin");
    let mut displayed = pending
        .expose_for_display(str::to_owned)
        .expect("first display");
    // The first character of the first group, changed to another seed character.
    let first = displayed.remove(0);
    displayed.insert(0, if first == 'a' { 'b' } else { 'a' });
    let refused = ListingGrant::of_typed_seed(&displayed).err();
    assert!(
        matches!(
            refused,
            Some(TypedSeedGrantError::NotASeed(
                SeedError::CheckMismatch { .. }
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(
        ListingGrant::of_typed_seed("").err(),
        Some(TypedSeedGrantError::NotASeed(SeedError::TooShort))
    );
}

#[test]
fn a_password_grant_is_bound_to_the_sealed_seed() {
    let (root_key, wrapped) = profile_key();
    let seed = Seed::from_provisioning(provisioning_a()).expect("seed");
    let account_id = bound(provisioning_a());
    let sealed = SealedSeed::seal(&seed, &root_key).expect("sealed");

    let (opened, mut grant) =
        ListingGrant::of_password_unlock(unlock(&wrapped), &sealed, &account_id)
            .expect("the root key of the profile opens its seed");
    drop(opened);
    let own = Account::of(provisioning_a());
    let bytes = sign_with(&own, grant.take().expect("a unit")).expect("signs for its seed");
    VerifiedDeviceList::verify(&bytes, own.keys(), None).expect("verifies");
    let stranger = Account::of(provisioning_b());
    assert_eq!(
        sign_with(&stranger, grant.take().expect("a unit")),
        Err(RecordError::WrongAccount)
    );
}

#[test]
fn a_root_key_of_another_profile_mints_no_grant() {
    let (root_key, _wrapped) = profile_key();
    let (_other_root, other_wrapped) = profile_key();
    let seed = Seed::from_provisioning(provisioning_a()).expect("seed");
    let account_id = bound(provisioning_a());
    let sealed = SealedSeed::seal(&seed, &root_key).expect("sealed");

    let refused = ListingGrant::of_password_unlock(unlock(&other_wrapped), &sealed, &account_id);
    assert_eq!(
        refused.err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
    let other_account = bound(provisioning_b());
    let (root_again, wrapped_again) = profile_key();
    let sealed_again = SealedSeed::seal(&seed, &root_again).expect("sealed");
    let wrong_binding =
        ListingGrant::of_password_unlock(unlock(&wrapped_again), &sealed_again, &other_account);
    assert_eq!(
        wrong_binding.err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
}
