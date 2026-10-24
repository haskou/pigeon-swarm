// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures shared by the unit tests of `device_bundle`, `prekey_batch` and
//! `identity_records::device_join` (compiled only under `cfg(test)`): real
//! accounts from test seeds, real device keys, real signed `DeviceList`s. No
//! doubles.

use crate::device::DeviceId;
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use crate::identity::IdentityPrivateKey;
use crate::identity_pq::IdentityPqKey;
use crate::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use crate::identity_records::{AccountKeys, RecordSigner};
use crate::seed::Seed;

/// ADR 0001 section 2.4 vector 1 seed. A test string, not an account.
pub(crate) const SEED_V1: &[u8; 64] =
    b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
/// ADR 0001 section 2.4 vector 2 seed.
pub(crate) const SEED_V2: &[u8; 64] =
    b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// The private keys of a test account.
pub(crate) struct TestAccount {
    pub(crate) identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
}

impl TestAccount {
    pub(crate) fn of(seed: &[u8; 64]) -> Self {
        let seed = Seed::from_provisioning(seed).expect("canonical test seed");
        Self {
            identity: seed.identity().expect("identity"),
            identity_pq: seed.identity_pq().expect("pq identity"),
        }
    }

    pub(crate) fn signer(&self) -> RecordSigner<'_> {
        RecordSigner::new(&self.identity, &self.identity_pq).expect("signer")
    }

    pub(crate) fn keys(&self) -> AccountKeys {
        self.signer().keys().clone()
    }

    /// A signed `DeviceList` of `version` with `devices`.
    pub(crate) fn device_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        self.signer()
            .device_list(version, devices)
            .expect("signed device list")
    }

    /// The active holder of `device_id` in a fresh verified list of `devices`.
    pub(crate) fn active_device(&self, devices: &DeviceSet, device_id: u8) -> RemoteDevice {
        let list = VerifiedDeviceList::verify(&self.device_list(1, devices), &self.keys(), None)
            .expect("verifies");
        list.active_device(device(device_id)).expect("active")
    }
}

pub(crate) fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid device id")
}

pub(crate) fn public(key: &DeviceAuthKey) -> DeviceAuthPublicKey {
    key.public_key().expect("public key")
}

/// A set with `keys` added under their ids, in order.
pub(crate) fn set_of(keys: &[(u8, &DeviceAuthKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (id, key) in keys {
        set.add(device(*id), public(key)).expect("added");
    }
    set
}
