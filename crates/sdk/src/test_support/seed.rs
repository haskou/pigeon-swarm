// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK read a seed from text (ADR 0001 section 2.5.1): a test
//! calls [`from_provisioning`] for a seed of its own constant or of the bytes a created profile gave
//! it.
//!
//! The fixed seeds of a test come from `pigeon_crypto::mothers`; this module also holds the
//! device id, the password of a profile and the password of a drafted device that the tests share.

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthPublicKey, error::SeedError,
    identity_records::device_list::DeviceSet, registration_id::RegistrationId, seed::Seed,
};
use pigeon_store::correspondents::trust::PqKeyBytes;

use crate::identity::PublishRequest;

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
    Seed::from_provisioning(bytes)
}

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
    pigeon_crypto::mothers::device_auth_public_key()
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

#[cfg(test)]
mod tests {
    use super::hex;

    #[test]
    fn hex_is_two_lower_case_digits_a_byte() {
        assert_eq!(hex(&[0x00, 0x0a, 0xff]), "000aff");
    }
}
