// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule of the rotation on values and bytes: the strict decoder
//! (`decode`) and the rules of the rounds (`rules`), with a scripted time and a
//! scripted draw. The calls that read and write the record in a transaction are
//! covered by `tests/stored.rs` (a real `SQLCipher` file) and by the
//! SDK tests that commit real transitions (`pigeon-sdk`,
//! `profile::own_observation`).

use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_proto::identity_records::NetworkId;

use super::RotationMark;
use super::record::{KEY_LEN, KeySet, MailboxSchedule, Round};

mod decode;
mod property;
mod rules;
mod stored;

pub(super) fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

pub(super) fn sorted_keys(count: usize) -> Vec<DeviceAuthPublicKey> {
    let mut keys: Vec<_> = (0..count).map(|_| key()).collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys
}

pub(super) fn set_of(keys: &[DeviceAuthPublicKey]) -> KeySet {
    keys.iter().map(|key| (key.serialize(), *key)).collect()
}

pub(super) fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

pub(super) fn round(
    written_at: u64,
    deadline: u64,
    sealed: bool,
    keys: &[DeviceAuthPublicKey],
) -> Round {
    Round {
        written_at,
        deadline,
        sealed,
        rotated_version: None,
        keys: set_of(keys),
    }
}

/// A sealed round linked to the registration version `version`.
pub(super) fn linked_round(
    written_at: u64,
    deadline: u64,
    version: u64,
    keys: &[DeviceAuthPublicKey],
) -> Round {
    Round {
        rotated_version: Some(version),
        ..round(written_at, deadline, true, keys)
    }
}

pub(super) fn schedule(rotated_for: &[DeviceAuthPublicKey], rounds: Vec<Round>) -> MailboxSchedule {
    MailboxSchedule {
        rotated_for: set_of(rotated_for),
        rounds,
    }
}

pub(super) fn mark_of(mailboxes: Vec<(NetworkId, MailboxSchedule)>) -> RotationMark {
    RotationMark {
        mailboxes: mailboxes.into_iter().collect(),
    }
}

#[test]
fn the_stored_key_width_is_the_serialized_width_of_a_device_key() {
    assert_eq!(key().serialize().len(), KEY_LEN);
}
