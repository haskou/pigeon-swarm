// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK call `RecordSigner::device_list`,
//! `RecordSigner::device_list_with_intent` and `registration::first_records`,
//! which `crates/sdk/clippy.toml` bans: a test signs
//! the `DeviceList` of a test account or a contact through [`device_list`], the
//! list of a gated keep with its intended change through
//! [`device_list_with_intent`], and the first records of a test account
//! through [`first_records`], so the number of reviewed `#[expect]` sites stays
//! one per signer. The product signs through
//! its own reviewed sites only (see `revocation`). Each `#[expect]` here is
//! also the negative control of its `clippy.toml` entry: an entry that stops
//! firing leaves the expectation unfulfilled, which fails `clippy -D warnings`.
//! A list with a chosen checkpoint, which no signer writes, is signed through
//! [`checkpoint_list`].

use pigeon_core::{account::Account, error::CoreError, registration::FirstRecords};
use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    error::RecordError,
    identity_records::{
        RecordSigner,
        device_list::{
            DeviceSet,
            observation::intended::{IntendedDeviceList, ListIntent},
        },
    },
};
use pigeon_proto::identity_records::NetworkId;

/// Signs `DeviceList` `version` with `devices` using `signer`, as a test plays
/// a device that holds the keys of its account; no list is replaced, so no
/// extras are carried.
///
/// # Errors
/// As `RecordSigner::device_list`.
pub(crate) fn device_list(
    signer: &RecordSigner<'_>,
    version: u64,
    devices: &DeviceSet,
) -> Result<Vec<u8>, RecordError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the signer of the SDK unit tests, over test accounts"
    )]
    let list = signer.device_list(version, devices, &[]);
    list
}

/// Signs `DeviceList` `version` with `devices` using `signer`, with `intent` as
/// the change of the gated operation a test plays (A9, or the failure rule of
/// a reconcile); no list is replaced, so no extras are carried.
///
/// # Errors
/// As `RecordSigner::device_list_with_intent`.
pub(crate) fn device_list_with_intent(
    signer: &RecordSigner<'_>,
    version: u64,
    devices: &DeviceSet,
    intent: &ListIntent<'_>,
) -> Result<IntendedDeviceList, RecordError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the signer of the SDK unit tests for a gated keep, over test accounts"
    )]
    let list = signer.device_list_with_intent(version, devices, intent, &[]);
    list
}

/// The first records of `account` as the device whose authentication key is
/// `device_key`, listing `networks`: the way a test plays a device that has
/// just been created. The first list is one device and no tombstones, so a
/// product path must never sign it (spec sections 3.1 and 3.2).
///
/// # Errors
/// As `registration::first_records`.
pub(crate) fn first_records(
    account: &Account,
    device_key: &DeviceAuthKey,
    networks: Vec<NetworkId>,
    clock: &dyn Clock,
) -> Result<FirstRecords, CoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the first records of the SDK unit tests, over test accounts"
    )]
    let records = pigeon_core::registration::first_records(account, device_key, networks, clock);
    records
}

/// One entry of a list with a chosen checkpoint: id, key, revoked, `added_at`.
#[derive(Clone, Copy)]
pub(crate) struct CheckpointEntry {
    id: u8,
    key: pigeon_crypto::device_auth::DeviceAuthPublicKey,
    revoked: bool,
    added_at: u64,
}

/// `key` listed under `id`, first listed at `added_at`.
pub(crate) const fn live(
    id: u8,
    key: pigeon_crypto::device_auth::DeviceAuthPublicKey,
    added_at: u64,
) -> CheckpointEntry {
    CheckpointEntry {
        id,
        key,
        revoked: false,
        added_at,
    }
}

/// `key` revoked under `id`, first listed at `added_at`.
pub(crate) const fn tombstone(
    id: u8,
    key: pigeon_crypto::device_auth::DeviceAuthPublicKey,
    added_at: u64,
) -> CheckpointEntry {
    CheckpointEntry {
        id,
        key,
        revoked: true,
        added_at,
    }
}

/// Signs a `DeviceList` of the account of `identity` at `version` with the
/// checkpoint `floor` and `compacted_count` and the entries `entries` (spec
/// section 3.10.4 point 7): the writer API cannot sign a chosen floor or
/// chosen `added_at` values, so the list is signed with `dual_sign` over its
/// own signed message, real keys and real signatures.
pub(crate) fn checkpoint_list(
    identity: &pigeon_crypto::identity::IdentityPrivateKey,
    identity_pq: &pigeon_crypto::identity_pq::IdentityPqKey,
    version: u64,
    floor: u64,
    compacted_count: u32,
    entries: &[CheckpointEntry],
) -> Vec<u8> {
    use pigeon_proto::identity_records::{
        DEVICE_LIST_DOMAIN, DeviceEntry, DeviceList, DeviceState, IdentityRecordFields as _,
        RecordExtras, RecordSignature, Signed,
    };
    let account_id = *RecordSigner::new(identity, identity_pq)
        .unwrap()
        .keys()
        .account_id()
        .as_bytes();
    let mut devices: Vec<DeviceEntry> = entries
        .iter()
        .map(|entry| DeviceEntry {
            auth_public_key: entry.key.serialize(),
            device_id: entry.id,
            state: if entry.revoked {
                DeviceState::Revoked
            } else {
                DeviceState::Listed
            },
            added_at: entry.added_at,
        })
        .collect();
    devices.sort_by_key(|entry| entry.auth_public_key);
    let fields = DeviceList {
        account_id,
        version,
        floor,
        compacted_count,
        devices,
        extras: RecordExtras::empty(),
    };
    let message = fields.signed_message().unwrap();
    let signature = pigeon_crypto::dual_signature::dual_sign(
        identity,
        identity_pq,
        DEVICE_LIST_DOMAIN,
        &message[DEVICE_LIST_DOMAIN.len()..],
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
