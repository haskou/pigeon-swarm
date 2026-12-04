// SPDX-License-Identifier: AGPL-3.0-only
//! The identifiers of the SDK API and of the lower crates, converted through their bytes.
//!
//! The SDK API names its own types (`pigeon_sdk::DeviceId`, `NetworkId`, `DeviceAuthPublicKey`,
//! `RegistrationId`) and offers no conversion from a lower type, so a test that builds a record
//! with the lower crates and then drives the SDK crosses here, by the same public value
//! (`new(get())`, `from_serialized(serialize())`) that a client would use.

use pigeon_core::account::Account;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::{
    AccountKeys,
    device_list::{DeviceSet, VerifiedDeviceList},
    linking_bundle::{fingerprint::LinkingFingerprint, temporary::TemporaryIdentity},
};
use pigeon_crypto::{device::DeviceId, registration_id::RegistrationId};
use pigeon_proto::identity_records::NetworkId;

/// The SDK id of the lower network id.
pub fn sdk_network_of(network: &NetworkId) -> pigeon_sdk::NetworkId {
    pigeon_sdk::NetworkId::new(network.as_bytes().to_vec()).unwrap()
}

/// The lower id of the SDK network id.
pub fn lower_network_of(network: &pigeon_sdk::NetworkId) -> NetworkId {
    NetworkId::new(network.as_bytes().to_vec()).unwrap()
}

/// The SDK id of the lower device id.
pub fn sdk_device(id: DeviceId) -> pigeon_sdk::DeviceId {
    pigeon_sdk::DeviceId::new(id.get()).unwrap()
}

/// The lower id of the SDK device id.
pub fn lower_device(id: pigeon_sdk::DeviceId) -> DeviceId {
    DeviceId::new(id.get()).unwrap()
}

/// The SDK key of the lower device key.
pub fn sdk_key(key: &DeviceAuthPublicKey) -> pigeon_sdk::DeviceAuthPublicKey {
    pigeon_sdk::DeviceAuthPublicKey::from_serialized(&key.serialize()).unwrap()
}

/// The lower key of the SDK device key.
pub fn lower_key(key: &pigeon_sdk::DeviceAuthPublicKey) -> DeviceAuthPublicKey {
    DeviceAuthPublicKey::from_serialized(&key.serialize()).unwrap()
}

/// The SDK registration id of the lower one.
pub fn sdk_registration(id: RegistrationId) -> pigeon_sdk::RegistrationId {
    pigeon_sdk::RegistrationId::new(id.get()).unwrap()
}

/// The SDK id of the account whose keys are `keys`, built the way a client
/// builds it: from the two public identity keys, which the SDK types take by
/// their bytes.
pub fn sdk_account_of(keys: &AccountKeys) -> pigeon_sdk::AccountId {
    let identity =
        pigeon_sdk::IdentityPublicKey::from_serialized(&keys.identity_public_key().serialize())
            .unwrap();
    let identity_pq =
        pigeon_sdk::IdentityPqPublicKey::from_bytes(keys.identity_pq_public_key().as_bytes())
            .unwrap();
    pigeon_sdk::AccountId::of(&identity, &identity_pq)
}

/// The SDK id of `account`.
pub fn sdk_account(account: &Account) -> pigeon_sdk::AccountId {
    sdk_account_of(account.keys().unwrap())
}

/// The lower device set of the kept list `kept`, with the `added_at` of every
/// key: the form a test that plays a sibling device signs its next list from.
/// It is read back through the lower verifier from the kept bytes, as any
/// device holding the seed would.
pub fn lower_devices(kept: &pigeon_sdk::VerifiedOwnList, account: &Account) -> DeviceSet {
    lower_list(kept, account.keys().unwrap()).devices().clone()
}

/// The lower verified list of the kept list `kept`, read back from its bytes
/// under the account keys `keys`.
pub fn lower_list(kept: &pigeon_sdk::VerifiedOwnList, keys: &AccountKeys) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(kept.bytes(), keys, None).unwrap()
}

/// The SDK id of the temporary identity of a new device, as its linking code
/// carries it.
pub fn sdk_temporary_id(identity: &TemporaryIdentity) -> pigeon_sdk::LinkingTemporaryId {
    let key =
        pigeon_sdk::IdentityPublicKey::from_serialized(&identity.identity_public_key().serialize())
            .unwrap();
    pigeon_sdk::LinkingTemporaryId::of(&key)
}

/// The lower fingerprint of the bytes a linking code carries.
pub fn lower_fingerprint(bytes: &[u8; 32]) -> LinkingFingerprint {
    LinkingFingerprint::from_bytes(bytes).unwrap()
}
