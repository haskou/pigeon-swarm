// SPDX-License-Identifier: AGPL-3.0-only
//! The identifiers of the SDK API and of the lower crates, converted through their bytes.
//!
//! The SDK API names its own types (`pigeon_sdk::DeviceId`, `NetworkId`, `DeviceAuthPublicKey`,
//! `RegistrationId`) and offers no conversion from a lower type, so a test that builds a record
//! with the lower crates and then drives the SDK crosses here, by the same public value
//! (`new(get())`, `from_serialized(serialize())`) that a client would use.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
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
