// SPDX-License-Identifier: AGPL-3.0-only
//! Binds every public function, method and constructor of `pigeon-crypto` to its
//! explicit signature (ADR 0001 section 2.7 rule 1).
//!
//! A signature change, in particular one that mentions a libsignal type, is a
//! compile error in this file and therefore a reviewed edit. This file alone
//! does not notice a *new* item that nobody binds; `tests/public_inventory.rs`
//! does, and fails by itself.
#![allow(
    clippy::type_complexity,
    reason = "each binding spells a full signature on purpose; aliases would hide it"
)]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::clock::Clock;
use pigeon_crypto::creation::{GROUP_COUNT, GROUP_LEN, PendingSeed, begin};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{
    DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature, SIGNATURE_LEN,
};
use pigeon_crypto::dual_signature::{
    CLASSICAL_SIGNATURE_LEN, DualSignature, dual_sign, dual_verify,
};
use pigeon_crypto::error::{
    AlreadyDisplayed, ConfirmError, CryptoError, IdentityKeyError, KdfError, LocalProtectionError,
    PasswordError, SeedError,
};
use pigeon_crypto::identity::{IdentityPrivateKey, IdentityPublicKey};
use pigeon_crypto::identity_pq::{
    IdentityPqKey, IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN, PQ_SIGNATURE_LEN,
};
use pigeon_crypto::kdf::{RamPolicy, UnlockBudget};
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::{
    MonotonicClock, RootKey, UnlockEnvironment, Unlocked, UpgradeGate, WrappedRootKey,
    change_password, create_password_only, create_password_only_with_seed, reduce_memory_use,
    strengthen_now, unlock_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::prekeys::{PrivatePrekeys, PublicBundle, generate_prekeys};
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::{
    CIPHERTEXT_OVERHEAD_BYTES, MAX_CIPHERTEXT_BYTES, MAX_PLAINTEXT_BYTES, Session,
};
use zeroize::Zeroizing;

#[test]
fn every_public_function_has_the_documented_signature() {
    // seed.rs
    let _: fn(&[u8]) -> Result<Seed, SeedError> = Seed::from_provisioning;
    let _: fn(&str) -> Result<Seed, SeedError> = Seed::parse_typed;
    // creation.rs
    let _: fn(&mut PendingSeed, fn(&str) -> u8) -> Result<u8, AlreadyDisplayed> =
        PendingSeed::expose_for_display;
    let _: fn(&PendingSeed) -> usize = PendingSeed::confirmation_group;
    let _: fn() -> Result<PendingSeed, CryptoError> = begin;
    let _: fn(PendingSeed, &str) -> Result<Seed, ConfirmError> = PendingSeed::confirm;
    let _: fn(&Seed) -> Result<IdentityPrivateKey, CryptoError> = Seed::identity;
    // identity.rs
    let _: fn(&IdentityPrivateKey) -> Result<IdentityPublicKey, CryptoError> =
        IdentityPrivateKey::public_key;
    let _: fn(&[u8]) -> Result<IdentityPublicKey, IdentityKeyError> =
        IdentityPublicKey::from_serialized;
    let _: fn(&IdentityPublicKey) -> [u8; 33] = IdentityPublicKey::serialize;
    // account.rs
    let _: fn(&IdentityPublicKey) -> AccountId = AccountId::of;
    let _: for<'a> fn(&'a AccountId) -> &'a [u8; ACCOUNT_ID_LEN] = AccountId::as_bytes;
    // device.rs
    let _: fn(u8) -> Result<DeviceId, CryptoError> = DeviceId::new;
    let _: fn(DeviceId) -> u8 = DeviceId::get;
    // prekeys.rs
    let _: fn(
        &IdentityPrivateKey,
        DeviceId,
        &dyn Clock,
    ) -> Result<(PublicBundle, PrivatePrekeys), CryptoError> = generate_prekeys;
    let _: for<'a> fn(&'a PublicBundle) -> &'a IdentityPublicKey = PublicBundle::identity_key;
    let _: fn(&PublicBundle) -> DeviceId = PublicBundle::device_id;
    let _: fn(&PublicBundle) -> Result<Vec<u8>, CryptoError> = PublicBundle::to_bytes;
    let _: fn(&[u8]) -> Result<PublicBundle, CryptoError> = PublicBundle::from_bytes;
    // session.rs
    let _: fn(
        &IdentityPrivateKey,
        DeviceId,
        &AccountId,
        &PublicBundle,
        Arc<dyn Clock>,
    ) -> Result<Session, CryptoError> = Session::initiate;
    let _: fn(
        &IdentityPrivateKey,
        PrivatePrekeys,
        &AccountId,
        DeviceId,
        Arc<dyn Clock>,
    ) -> Result<Session, CryptoError> = Session::accept;
    let _: fn(&mut Session, &[u8]) -> Result<Vec<u8>, CryptoError> = Session::encrypt;
    // The plaintext comes back in a zeroizing buffer (ADR 0001 rule 5).
    let _: fn(&mut Session, &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> = Session::decrypt;
    // device_auth.rs
    let _: fn() -> Result<DeviceAuthKey, CryptoError> = DeviceAuthKey::generate;
    let _: fn(&DeviceAuthKey) -> Result<DeviceAuthPublicKey, CryptoError> =
        DeviceAuthKey::public_key;
    let _: fn(&DeviceAuthKey, &[u8]) -> Result<DeviceAuthSignature, CryptoError> =
        DeviceAuthKey::sign;
    let _: fn(&[u8]) -> Result<DeviceAuthPublicKey, IdentityKeyError> =
        DeviceAuthPublicKey::from_serialized;
    let _: fn(&DeviceAuthPublicKey) -> [u8; 33] = DeviceAuthPublicKey::serialize;
    let _: fn(&DeviceAuthPublicKey, &[u8], &DeviceAuthSignature) -> Result<(), CryptoError> =
        DeviceAuthPublicKey::verify;
    let _: fn(&[u8]) -> Result<DeviceAuthSignature, CryptoError> = DeviceAuthSignature::from_bytes;
    let _: for<'a> fn(&'a DeviceAuthSignature) -> &'a [u8; SIGNATURE_LEN] =
        DeviceAuthSignature::as_bytes;
    // password.rs (ADR 0002 section 2.2)
    let _: fn(&str) -> Result<Password, PasswordError> = Password::for_set;
    let _: fn(&str) -> Result<Password, PasswordError> = Password::for_unlock;
    // kdf.rs and error.rs (ADR 0002 sections 2.4, 2.5)
    let _: fn(Duration) -> Result<UnlockBudget, KdfError> = UnlockBudget::new;
    let _: fn(UnlockBudget) -> Duration = UnlockBudget::get;
    let _: fn(&KdfError) -> bool = KdfError::is_retryable;
}

/// The local-protection entry points of PS-021 (spec 3.3, ADR 0002, ADR 0008).
#[test]
fn every_local_protection_function_has_the_documented_signature() {
    let _: fn() -> UpgradeGate = UpgradeGate::new;
    let _: fn(&[u8]) -> Result<WrappedRootKey, LocalProtectionError> = WrappedRootKey::from_bytes;
    let _: fn(&WrappedRootKey) -> Vec<u8> = WrappedRootKey::to_bytes;
    let _: fn(Unlocked) -> (RootKey, Option<WrappedRootKey>) = Unlocked::into_parts;
    let _: for<'a> fn(
        &Password,
        &UnlockEnvironment<'a>,
    ) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> = create_password_only;
    let _: for<'a> fn(
        &WrappedRootKey,
        &Password,
        RamPolicy,
        &UnlockEnvironment<'a>,
    ) -> Result<Unlocked, LocalProtectionError> = unlock_password_only;
    let _: for<'a> fn(
        &WrappedRootKey,
        &Password,
        &Password,
        &UnlockEnvironment<'a>,
    ) -> Result<WrappedRootKey, LocalProtectionError> = change_password;
    let _: for<'a> fn(
        &WrappedRootKey,
        &Password,
        &UnlockEnvironment<'a>,
    ) -> Result<WrappedRootKey, LocalProtectionError> = reduce_memory_use;
    let _: for<'a> fn(
        &WrappedRootKey,
        &Password,
        &UnlockEnvironment<'a>,
    ) -> Result<WrappedRootKey, LocalProtectionError> = strengthen_now;
    let _: fn(&(dyn MonotonicClock + 'static)) -> Duration = <dyn MonotonicClock>::now;
    let _: fn(&WrappedRootKey) -> u8 = WrappedRootKey::factor_kind_id;
    // PS-235 (ADR 0013): the root key hedged with the seed; the health check.
    let _: for<'a> fn(
        &Password,
        &Seed,
        &UnlockEnvironment<'a>,
    ) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> = create_password_only_with_seed;
    let _: fn() = pigeon_crypto::random::check_generator;
    // local_protection/database_key.rs (spec 3.3, PS-021 decision D2)
    let _: fn(&RootKey) -> Result<(DatabaseKey, WrappedDatabaseKey), LocalProtectionError> =
        create_database_key;
    let _: fn(&RootKey, &WrappedDatabaseKey) -> Result<DatabaseKey, LocalProtectionError> =
        open_database_key;
    let _: fn(&[u8]) -> Result<WrappedDatabaseKey, LocalProtectionError> =
        WrappedDatabaseKey::from_bytes;
    let _: fn(&WrappedDatabaseKey) -> [u8; WrappedDatabaseKey::LEN] = WrappedDatabaseKey::to_bytes;
    let _: fn(
        &DatabaseKey,
        fn(&str) -> Result<(), LocalProtectionError>,
    ) -> Result<(), LocalProtectionError> = DatabaseKey::with_sqlcipher_key_statement;
}

/// PS-265 (ADR 0012 section 2.8): the ML-DSA-65 identity key and the dual
/// signatures. No `ml_dsa` type appears in any of these signatures.
#[test]
fn every_hybrid_signature_function_has_the_documented_signature() {
    let _: fn(&Seed) -> Result<IdentityPqKey, CryptoError> = Seed::identity_pq;
    let _: fn(&IdentityPqKey) -> Result<IdentityPqPublicKey, CryptoError> =
        IdentityPqKey::public_key;
    let _: fn(&[u8]) -> Result<IdentityPqPublicKey, CryptoError> = IdentityPqPublicKey::from_bytes;
    let _: for<'a> fn(&'a IdentityPqPublicKey) -> &'a [u8; PQ_PUBLIC_KEY_LEN] =
        IdentityPqPublicKey::as_bytes;
    let _: fn(&[u8], &[u8]) -> Result<DualSignature, CryptoError> = DualSignature::from_parts;
    let _: for<'a> fn(&'a DualSignature) -> &'a [u8; CLASSICAL_SIGNATURE_LEN] =
        DualSignature::classical;
    let _: for<'a> fn(&'a DualSignature) -> &'a [u8; PQ_SIGNATURE_LEN] =
        DualSignature::post_quantum;
    let _: fn(
        &IdentityPrivateKey,
        &IdentityPqKey,
        &[u8],
        &[u8],
    ) -> Result<DualSignature, CryptoError> = dual_sign;
    let _: fn(
        &IdentityPublicKey,
        &IdentityPqPublicKey,
        Option<&IdentityPqPublicKey>,
        &[u8],
        &[u8],
        &DualSignature,
    ) -> Result<(), CryptoError> = dual_verify;
    assert_eq!(PQ_PUBLIC_KEY_LEN, 1952);
    assert_eq!(PQ_SIGNATURE_LEN, 3309);
    assert_eq!(CLASSICAL_SIGNATURE_LEN, 64);
}

/// `pigeon_crypto::clock::Clock` is a re-export, so its signature lives in
/// `pigeon-platform` and the inventory only lists the `use` line (ADR 0004
/// section 4). This binds both: the coercions below compile in both directions
/// only if the two paths name the same trait, and the method keeps its signature.
#[test]
fn the_clock_is_the_platform_trait_with_the_documented_signature() {
    fn into_crypto(clock: &dyn pigeon_platform::clock::Clock) -> &dyn Clock {
        clock
    }
    fn into_platform(clock: &dyn Clock) -> &dyn pigeon_platform::clock::Clock {
        clock
    }
    // `Session` keeps the clock behind an `Arc` shared across threads.
    fn assert_shareable<T: Send + Sync + ?Sized>() {}

    let _: fn(&dyn pigeon_platform::clock::Clock) -> &dyn Clock = into_crypto;
    let _: fn(&dyn Clock) -> &dyn pigeon_platform::clock::Clock = into_platform;
    let _: fn(&(dyn Clock + 'static)) -> SystemTime = <dyn Clock>::now;
    assert_shareable::<dyn Clock>();
}

#[test]
fn the_public_limits_have_the_documented_values() {
    // Spec 4.5: the largest mailbox blob is 256 KiB; the plaintext limit is that
    // minus the overhead reserve (framing + libsignal + padding header).
    assert_eq!(CIPHERTEXT_OVERHEAD_BYTES, 4_096);
    assert_eq!(MAX_PLAINTEXT_BYTES, 256 * 1024 - CIPHERTEXT_OVERHEAD_BYTES);
    assert_eq!(MAX_PLAINTEXT_BYTES, 258_048);
    assert_eq!(MAX_CIPHERTEXT_BYTES, 256 * 1024);
    assert_eq!(SIGNATURE_LEN, 64);
    assert_eq!(ACCOUNT_ID_LEN, 32);
    // Spec section 1 "Seed confirmation": 16 display groups of 4 characters.
    assert_eq!(GROUP_COUNT, 16);
    assert_eq!(GROUP_LEN, 4);
    // ADR 0002 section 2.5: unlock budget 250 to 3000 ms, default 1000 ms.
    assert_eq!(UnlockBudget::MIN, Duration::from_millis(250));
    assert_eq!(UnlockBudget::MAX, Duration::from_millis(3000));
    assert_eq!(UnlockBudget::DEFAULT.get(), Duration::from_millis(1000));
    // The longest wrap: 4-byte preamble, 30-byte KDF header, 12-byte nonce,
    // 32-byte sealed root key and 16-byte tag.
    assert_eq!(WrappedRootKey::MAX_LEN, 94);
    // version, 12-byte nonce, 32-byte sealed database key, 16-byte tag.
    assert_eq!(WrappedDatabaseKey::LEN, 61);
}
