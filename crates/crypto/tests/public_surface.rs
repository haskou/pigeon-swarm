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
use std::time::SystemTime;

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::clock::Clock;
use pigeon_crypto::creation::{GROUP_COUNT, GROUP_LEN, PendingSeed, begin};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{
    DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature, SIGNATURE_LEN,
};
use pigeon_crypto::error::{
    AlreadyDisplayed, ConfirmError, CryptoError, IdentityKeyError, SeedError,
};
use pigeon_crypto::identity::{IdentityPrivateKey, IdentityPublicKey};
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
}
