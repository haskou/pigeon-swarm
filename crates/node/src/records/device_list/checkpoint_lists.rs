// SPDX-License-Identifier: AGPL-3.0-only
//! Signed `DeviceList`s with a chosen checkpoint and chosen `added_at` values
//! (spec §3.10.4 point 7), for the node tests of tombstone compaction. The
//! writer API cannot sign such a list, so it is signed here with `dual_sign`
//! over the record's own signed message: real keys, real signatures.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::dual_signature::dual_sign;
use pigeon_crypto::mothers;
use pigeon_proto::identity_records::{
    DEVICE_LIST_DOMAIN, DeviceEntry, DeviceList, DeviceState, IdentityRecordFields as _,
    RecordExtras, RecordSignature, Signed,
};

/// One entry of a list under test: id, key, revoked, `added_at`.
#[derive(Clone, Copy)]
pub(in crate::records) struct Item {
    id: u8,
    key: DeviceAuthPublicKey,
    revoked: bool,
    added_at: u64,
}

/// `key` listed under `id`, first listed at `added_at`.
pub(in crate::records) const fn live(id: u8, key: DeviceAuthPublicKey, added_at: u64) -> Item {
    Item {
        id,
        key,
        revoked: false,
        added_at,
    }
}

/// `key` revoked under `id`, first listed at `added_at`.
pub(in crate::records) const fn tombstone(id: u8, key: DeviceAuthPublicKey, added_at: u64) -> Item {
    Item {
        id,
        key,
        revoked: true,
        added_at,
    }
}

/// The encoded list of `account` at `version` with the checkpoint `floor` and
/// `compacted_count` and the entries `items`, signed by the account.
pub(in crate::records) fn checkpoint_list(
    account: &mothers::Account,
    version: u64,
    floor: u64,
    compacted_count: u32,
    items: &[Item],
) -> Vec<u8> {
    let mut devices: Vec<DeviceEntry> = items
        .iter()
        .map(|item| DeviceEntry {
            auth_public_key: item.key.serialize(),
            device_id: item.id,
            state: if item.revoked {
                DeviceState::Revoked
            } else {
                DeviceState::Listed
            },
            added_at: item.added_at,
        })
        .collect();
    devices.sort_by_key(|entry| entry.auth_public_key);
    let fields = DeviceList {
        account_id: account.account_id_bytes(),
        version,
        floor,
        compacted_count,
        devices,
        extras: RecordExtras::empty(),
    };
    let message = fields.signed_message().unwrap();
    let signature = dual_sign(
        account.identity(),
        account.identity_pq(),
        DEVICE_LIST_DOMAIN,
        &message[DEVICE_LIST_DOMAIN.as_bytes().len()..],
    )
    .unwrap();
    Signed {
        fields,
        signature: RecordSignature::new(
            *signature.classical(),
            Box::new(*signature.post_quantum()),
        ),
    }
    .encode()
    .unwrap()
}
