// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK parse a seed from text and read the seed of a core
//! account, which `crates/sdk/clippy.toml` bans (ADR 0001 section 2.5): a test calls
//! [`from_provisioning`] for a seed of its own constant or of the bytes a created profile gave
//! it, and [`account_seed`] for the seed a core account holds, so the reviewed `#[expect]` sites
//! stay one per entry; [`accepted_seed`] does the same for the seed a new device accepted (the
//! seed a profile keeps has its helper in `profile::test_mailboxes`). Each `#[expect]` here is also
//! the negative control of its `clippy.toml` entry: an entry that stops firing leaves the
//! expectation unfulfilled, which fails `clippy -D warnings`.
//!
//! The fixed seeds of a test come from `pigeon_crypto::mothers`; this module also holds the
//! device id, the password of a profile and the password of a drafted device that the tests share.

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    error::SeedError,
    identity_records::device_list::DeviceSet,
    registration_id::RegistrationId,
    seed::Seed,
};
use pigeon_store::correspondents::trust::PqKeyBytes;

use crate::{identity::PublishRequest, linking::AcceptedProvisioning};

/// The password of the profiles of the tests that do not name their own.
pub(crate) const PASSWORD: &str = "correct horse battery staple";

/// The password a drafted new device protects its profile with.
pub(crate) const NEW_DEVICE_PASSWORD: &str = "a password for the new device";

/// The device id `value`, which the tests take in the range of a device id.
pub(crate) fn device_id(value: u8) -> DeviceId {
    DeviceId::new(value).expect("a test device id is in the device id range")
}

/// The text of a mother provisioning payload (`pigeon_crypto::mothers`), for the
/// entries that take a seed as a string.
pub(crate) const fn mother_text(provisioning: &'static [u8; 64]) -> &'static str {
    match std::str::from_utf8(provisioning) {
        Ok(text) => text,
        Err(_) => panic!("a mother provisioning payload is ASCII"),
    }
}

/// The seed of the 64 canonical characters `bytes`, as the product parser reads it.
///
/// # Errors
/// As `Seed::from_provisioning`: the length or alphabet is not the canonical one.
pub(crate) fn from_provisioning(bytes: &[u8]) -> Result<Seed, SeedError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5): the one test parse of a seed in pigeon-sdk, over bytes the test passes"
    )]
    let parsed = Seed::from_provisioning(bytes);
    parsed
}

/// The seed `account` holds, borrowed, as `Account::seed` lends it.
pub(crate) fn account_seed(account: &Account) -> &Seed {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one test read of the seed of a core account in pigeon-sdk"
    )]
    let seed = account.seed();
    seed
}

/// The seed `accepted` carries, borrowed, as `AcceptedProvisioning::seed` lends it.
pub(crate) fn accepted_seed(accepted: &AcceptedProvisioning) -> &Seed {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one test read of the seed of an accepted provisioning in pigeon-sdk"
    )]
    let seed = accepted.seed();
    seed
}

/// The public post-quantum identity key of the account of `seed`.
/// The ML-DSA-87 key of the account of `seed`, as the key of another identity.
pub(crate) fn pq_key_of(seed: &[u8; 64]) -> PqKeyBytes {
    *Account::from_seed_bytes(seed, RegistrationId::generate())
        .unwrap()
        .identity_pq()
        .unwrap()
        .public_key()
        .unwrap()
        .as_bytes()
}

/// The account id of the account of `seed`, which no profile of the test holds.
pub(crate) fn account_id_of(seed: &[u8; 64]) -> AccountId {
    Account::from_seed_bytes(seed, RegistrationId::generate())
        .unwrap()
        .account_id()
        .unwrap()
}

/// The set of the first device alone: `device_id` with `key`.
pub(crate) fn first_devices(device_id: DeviceId, key: DeviceAuthPublicKey) -> DeviceSet {
    let mut devices = DeviceSet::new();
    devices.add(device_id, key).unwrap();
    devices
}

pub(crate) fn permanent_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .expect("device key")
        .public_key()
        .expect("public key")
}

pub(crate) fn publish_request(prekeys: usize) -> PublishRequest {
    PublishRequest {
        node_address: "unused: the double needs no address".to_owned(),
        networks: vec![b"public".to_vec()],
        one_time_prekeys: prekeys,
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}
