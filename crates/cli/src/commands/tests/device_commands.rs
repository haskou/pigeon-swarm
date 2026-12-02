// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of `devices` and `revoke-device` that need no node: which key an
//! id names (T5), the answer (T4), the question (T10, SR1), the result lines
//! (SR2) and the hand-off of `answer-change` (HO1). The runs through the real
//! binary and a real node are `tests/notices/device_commands`; the hand-off over
//! a real profile is `real_node/handoff`. The keys are real device keys.

use pigeon_crypto::{
    device::DeviceId as LowerDeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey as LowerKey},
    identity_records::device_list::{DeviceSet, observation::observed_set::ObservedSet},
};
use pigeon_sdk::{
    DeviceAccount, DeviceAuthPublicKey, DeviceFingerprint, DeviceId, OwnDeviceRow, RegistrationId,
    own_devices::rows_from,
};

mod answer;
mod gate;
mod handoff;
mod kept_texts;
mod listing;
mod logged_reason;
mod offline;
mod question;
mod resolve;

pub(super) fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

/// Real device keys as the SDK names them, ascending by their bytes (the order the lists keep).
pub(super) fn keys<const N: usize>() -> [DeviceAuthPublicKey; N] {
    let mut keys: Vec<LowerKey> = (0..N)
        .map(|_| {
            DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap()
        })
        .collect();
    keys.sort_by_key(LowerKey::serialize);
    let keys: Vec<DeviceAuthPublicKey> = keys
        .iter()
        .map(|key| DeviceAuthPublicKey::from_serialized(&key.serialize()).unwrap())
        .collect();
    keys.try_into().unwrap()
}

/// An observed set with no key, of an account no test depends on.
pub(super) fn empty_observed() -> ObservedSet {
    let account_id = DeviceAccount::from_seed_bytes(
        pigeon_crypto::mothers::provisioning_a(),
        RegistrationId::generate(),
    )
    .unwrap()
    .account_id()
    .unwrap();
    ObservedSet::empty(account_id)
}

/// The rows of `held` as the device with key `own` sees them, nothing observed.
pub(super) fn rows_of(held: &DeviceSet, own: &DeviceAuthPublicKey) -> Vec<OwnDeviceRow> {
    rows_from(held, &empty_observed(), own)
}

/// A list of `entries` (id, key), in order, none revoked.
pub(super) fn listed(entries: &[(u8, DeviceAuthPublicKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (device, key) in entries {
        set.add(LowerDeviceId::new(*device).unwrap(), lower(key))
            .unwrap();
    }
    set
}

/// The key as the lower crates hold it, for a list built below the SDK.
pub(super) fn lower(key: &DeviceAuthPublicKey) -> LowerKey {
    LowerKey::from_serialized(&key.serialize()).unwrap()
}

/// The text of the fingerprint of `key`.
pub(super) fn fingerprint(key: &DeviceAuthPublicKey) -> String {
    DeviceFingerprint::of(key).to_string()
}
