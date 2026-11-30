// SPDX-License-Identifier: AGPL-3.0-only
//! The record of the rotation on bytes and on a real database: the strict codec (`decode`), the
//! round trip of the rules of `pigeon_core::rotation::rounds` through it (`property`), and the
//! calls that read and write the record in a transaction (`stored`, `applied`, on a real
//! `SQLCipher` file). The rules themselves are tested in core; the SDK tests commit real
//! transitions (`pigeon-sdk`, `profile::own_observation`).

use pigeon_core::rotation::rounds::{KeySet, MailboxSchedule, RoundParts};
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_proto::identity_records::NetworkId;

use super::RotationMark;

mod applied;
mod decode;
mod profile;
mod property;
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

pub(super) fn parts(
    written_at: u64,
    deadline: u64,
    sealed: bool,
    keys: &[DeviceAuthPublicKey],
) -> RoundParts {
    RoundParts {
        written_at,
        deadline,
        sealed,
        rotated_version: None,
        keys: set_of(keys),
    }
}

/// A sealed round linked to the registration version `version`.
pub(super) fn linked(
    written_at: u64,
    deadline: u64,
    version: u64,
    keys: &[DeviceAuthPublicKey],
) -> RoundParts {
    RoundParts {
        rotated_version: Some(version),
        ..parts(written_at, deadline, true, keys)
    }
}

pub(super) fn schedule(
    rotated_for: &[DeviceAuthPublicKey],
    rounds: Vec<RoundParts>,
) -> MailboxSchedule {
    MailboxSchedule::from_parts(set_of(rotated_for), rounds).unwrap()
}

pub(super) fn mark_of(mailboxes: Vec<(NetworkId, MailboxSchedule)>) -> RotationMark {
    let mut mark = RotationMark::default();
    for (network, schedule) in mailboxes {
        mark.put(network, schedule);
    }
    mark
}
