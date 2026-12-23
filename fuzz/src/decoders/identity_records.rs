// SPDX-License-Identifier: AGPL-3.0-only
//! Family F3, the signed identity records of spec section 3.1 (`IdentityDoc`, `DeviceList`,
//! `Profile`) in their protobuf form and the `HandleEntry` of spec 3.6.4 in its fixed layout: every
//! verifier of `pigeon-crypto`, the record gates of the node and the own-list reader of
//! `pigeon-core` decode them with these decoders first. A record is signed and hashed over these
//! bytes, so a second encoding of one value would be a second signature input.
//!
//! A node takes a `HandleEntry` from any publisher and runs [`PendingHandleEntry::check`], steps 1
//! to 8 of the refusal order (size cap, decode, field rules, keys, account, index key), before any
//! signature; the client runs the same steps on a lookup answer. The family runs those steps on
//! every accepted and refused handle input, under one fixed context ([`HANDLE_NOW`], the network
//! [`HANDLE_NETWORK`], the reserved names of [`HANDLE_RESERVED`]) and under both kinds of index key
//! of the seed name, and holds them to the decoder (oracle C4). The signatures (steps 9 and 10) are
//! not run: a fuzzed input fails them, at the cost of an ML-DSA-87 verify per input.

use std::sync::OnceLock;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::handle::index_key::{HandleIndexKey, IndexKind};
use pigeon_crypto::handle::name::{HandleName, ReservedNames};
use pigeon_crypto::identity_records::handle_entry::{
    HandleEntryContext, HandleEntryError, HandleEntryRules, PendingHandleEntry,
};
use pigeon_proto::directory::handle_limits::DEFAULT_MAX_CLOCK_SKEW_SECONDS;
use pigeon_proto::handle_entry::{
    HandleEntry, HandleEntryEncodingError, HandleIndexKind, HandleKind, HandleNameField,
    MAX_HANDLE_ENTRY_ENCODED, SignedHandleEntry,
};
use pigeon_proto::identity_records::{
    CLASSICAL_SIGNATURE_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceList, DeviceState,
    Extension, IDENTITY_PQ_PUBLIC_KEY_BYTES, IDENTITY_PUBLIC_KEY_BYTES, IdentityDoc,
    MAX_RECORD_BYTES, NetworkId, POST_QUANTUM_SIGNATURE_BYTES, Profile, RecordExtras,
    RecordSignature, Signed,
};

use super::{
    Verdict, base_point, breach, check_agreement, disagreement, fixed_account, fixed_pq_key,
    over_cap_seed, pick, same_bytes, seed,
};
use crate::breach::harness_fault;

/// The decoders, in selector order.
pub const DECODERS: [&str; 4] = [
    "identity_records::Signed<IdentityDoc>::decode",
    "identity_records::Signed<DeviceList>::decode",
    "identity_records::Signed<Profile>::decode",
    "handle_entry::SignedHandleEntry::decode",
];

/// The verifier's clock of every handle check, Unix seconds; the seeds are published at it.
pub const HANDLE_NOW: u64 = 1_800_000_000;
/// The network of every handle check and of the seeds.
pub const HANDLE_NETWORK: &[u8] = b"pigeon-public";
/// The reserved names of every handle check, so step 4 can refuse one.
pub const HANDLE_RESERVED: [&str; 3] = ["pigeon", "admin", "root"];
/// The name of the handle seeds, the one name both index keys of the check are made for.
pub const HANDLE_SEED_NAME: &str = "alice";

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let accepted = match index {
        0 => record(
            decoder,
            input,
            Signed::<IdentityDoc>::decode(input).map(|record| record.encode()),
        ),
        1 => record(
            decoder,
            input,
            Signed::<DeviceList>::decode(input).map(|record| record.encode()),
        ),
        2 => record(
            decoder,
            input,
            Signed::<Profile>::decode(input).map(|record| record.encode()),
        ),
        _ => handle_entry(decoder, input),
    };
    Some(Verdict { decoder, accepted })
}

/// Oracle C1 on an identity record: `encoded` is the product encoding of what the decoder read.
fn record<D, E>(
    decoder: &'static str,
    input: &[u8],
    encoded: Result<Result<Vec<u8>, E>, D>,
) -> bool {
    match encoded {
        Ok(Ok(encoded)) => {
            same_bytes(decoder, &encoded, input);
            true
        }
        Ok(Err(_)) => breach("C1", decoder, "an accepted record does not encode"),
        Err(_) => false,
    }
}

/// A handle record: oracle C1 on the decoder, then the check of steps 1 to 8 under both index keys,
/// each held to the decoder by oracle C4.
fn handle_entry(decoder: &'static str, input: &[u8]) -> bool {
    let read = SignedHandleEntry::decode(input);
    if let Ok(entry) = &read {
        same_bytes(decoder, &entry.encode(), input);
    }
    for checked in check_handle_entry(input) {
        check_handle_agreement(decoder, input, &read, &checked);
    }
    read.is_ok()
}

/// Oracle C4 between the handle decoder and the check: steps 1 to 3 of the check are the decoder,
/// so the check refuses by the encoding exactly the bytes the decoder refuses, for the same reason,
/// and an entry it passes is the decoded one, over the received bytes.
///
/// # Panics
///
/// With a HIGH breach of C4 when they disagree.
pub fn check_handle_agreement(
    decoder: &'static str,
    input: &[u8],
    read: &Result<SignedHandleEntry, HandleEntryEncodingError>,
    checked: &Result<PendingHandleEntry, HandleEntryError>,
) {
    match (read, checked) {
        (Err(refusal), Err(HandleEntryError::Encoding(again))) => check_agreement(
            decoder,
            refusal == again,
            "the check refuses the encoding for another reason than the decoder",
        ),
        (Err(_), _) => disagreement(decoder, "the check passed the encoding the decoder refuses"),
        (Ok(_), Err(HandleEntryError::Encoding(_))) => disagreement(
            decoder,
            "the check refused by the encoding bytes the decoder accepts",
        ),
        (Ok(entry), Ok(pending)) => check_agreement(
            decoder,
            pending.bytes() == input
                && pending.kind() == entry.fields.kind
                && pending.version() == entry.fields.version
                && pending.published_at() == entry.fields.published_at
                && pending.account_id().as_bytes() == &entry.fields.account_id,
            "the checked entry is not the decoded one",
        ),
        (Ok(_), Err(_)) => {}
    }
}

/// [`PendingHandleEntry::check`] on `input` under the family context: first under the full-handle
/// key of [`HANDLE_SEED_NAME`] and the seed account, then under its name-only key.
pub fn check_handle_entry(input: &[u8]) -> [Result<PendingHandleEntry, HandleEntryError>; 2] {
    let context = handle_context();
    context.index_keys.each_ref().map(|received_under| {
        PendingHandleEntry::check(
            input,
            &context.rules,
            &HandleEntryContext {
                network_id: &context.network_id,
                received_under,
                now: HANDLE_NOW,
            },
        )
    })
}

/// What every handle check of the family is run against, and the account of the seeds.
struct HandleContext {
    network_id: NetworkId,
    rules: HandleEntryRules,
    account_id: &'static AccountId,
    index_keys: [HandleIndexKey; 2],
}

fn handle_context() -> &'static HandleContext {
    static CONTEXT: OnceLock<HandleContext> = OnceLock::new();
    CONTEXT.get_or_init(|| {
        let Ok(network_id) = NetworkId::new(HANDLE_NETWORK.to_vec()) else {
            harness_fault("the handle network is refused");
        };
        let Ok(reserved) = ReservedNames::new(HANDLE_RESERVED) else {
            harness_fault("the reserved handle names are refused");
        };
        let Some(account_id) = fixed_account() else {
            harness_fault("the seed account cannot be built");
        };
        let Ok(name) = HandleName::from_canonical(HANDLE_SEED_NAME.as_bytes()) else {
            harness_fault("the seed handle name is refused");
        };
        let index_keys = [
            HandleIndexKey::of(IndexKind::FullHandle, &name, account_id),
            HandleIndexKey::of(IndexKind::Name, &name, account_id),
        ];
        HandleContext {
            network_id,
            rules: HandleEntryRules::new(reserved, DEFAULT_MAX_CLOCK_SKEW_SECONDS),
            account_id,
            index_keys,
        }
    })
}

/// A handle record of the seed account under the seed name for the key of `index`, published at
/// [`HANDLE_NOW`], so it passes every step of the check under that key; its signatures are filler,
/// as no step of the check reads them.
fn handle_record(kind: HandleKind, index: HandleIndexKind, version: u64) -> Vec<u8> {
    let context = handle_context();
    let Ok(name) = HandleNameField::new(HANDLE_SEED_NAME.as_bytes().to_vec()) else {
        harness_fault("the seed handle name does not fit its field");
    };
    SignedHandleEntry {
        fields: HandleEntry {
            kind,
            index,
            name,
            account_id: *context.account_id.as_bytes(),
            identity_public_key: base_point(),
            identity_pq_public_key: fixed_pq_key(),
            network_id: context.network_id.clone(),
            version,
            published_at: HANDLE_NOW,
        },
        signature: signature(),
    }
    .encode()
}

fn signature() -> RecordSignature {
    RecordSignature::new(
        [0x51; CLASSICAL_SIGNATURE_BYTES],
        Box::new([0x52; POST_QUANTUM_SIGNATURE_BYTES]),
    )
}

fn curve_key<const N: usize>(fill: u8) -> [u8; N] {
    let mut key = [fill; N];
    key[0] = 0x05;
    key
}

fn identity_doc() -> Signed<IdentityDoc> {
    let network_ids = [b"pigeon-private-1".to_vec(), b"pigeon-public".to_vec()]
        .into_iter()
        .filter_map(|id| NetworkId::new(id).ok())
        .collect();
    Signed {
        fields: IdentityDoc {
            account_id: [0x11; 32],
            version: 1,
            identity_public_key: curve_key::<IDENTITY_PUBLIC_KEY_BYTES>(0x12),
            identity_pq_public_key: Box::new([0x13; IDENTITY_PQ_PUBLIC_KEY_BYTES]),
            network_ids,
            extras: RecordExtras::empty(),
        },
        signature: signature(),
    }
}

fn device_list() -> Signed<DeviceList> {
    Signed {
        fields: DeviceList {
            account_id: [0x11; 32],
            version: 2,
            // A checkpoint, so the seed reaches its canonical rules: a live
            // key first listed below the floor and a tombstone at the floor.
            floor: 2,
            compacted_count: 1,
            devices: vec![
                DeviceEntry {
                    auth_public_key: curve_key::<DEVICE_AUTH_PUBLIC_KEY_BYTES>(0x21),
                    device_id: 1,
                    state: DeviceState::Listed,
                    added_at: 1,
                },
                DeviceEntry {
                    auth_public_key: curve_key::<DEVICE_AUTH_PUBLIC_KEY_BYTES>(0x22),
                    device_id: 2,
                    state: DeviceState::Revoked,
                    added_at: 2,
                },
            ],
            // Two unknown capabilities, one of them over one varint byte.
            extras: RecordExtras::new(vec![1, 300], Vec::new()).unwrap_or_default(),
        },
        signature: signature(),
    }
}

fn profile() -> Signed<Profile> {
    Signed {
        fields: Profile {
            account_id: [0x11; 32],
            version: 1,
            display_name: "Alice".to_owned(),
            bio: String::new(),
            avatar_thumbnail: None,
            banner_thumbnail: None,
            avatar_original: None,
            banner_original: None,
            extras: unknown_extension(),
        },
        signature: signature(),
    }
}

/// One unknown non-critical extension: kept under the signatures (spec §3.10.3).
fn unknown_extension() -> RecordExtras {
    Extension::new(7, false, b"later".to_vec())
        .and_then(|extension| RecordExtras::new(Vec::new(), vec![extension]))
        .unwrap_or_default()
}

/// The seeds of the family: one record of each kind, in its product encoding, and a handle entry
/// and its withdrawal for each of the two keys. A new seed goes to the end: the tests of the
/// family name a seed by its place.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    if let Ok(bytes) = identity_doc().encode() {
        seeds.push(seed(0, &bytes));
    }
    if let Ok(bytes) = device_list().encode() {
        seeds.push(seed(1, &bytes));
    }
    if let Ok(bytes) = profile().encode() {
        seeds.push(seed(2, &bytes));
    }
    let full_handle = HandleIndexKind::FullHandle;
    seeds.push(seed(3, &handle_record(HandleKind::Entry, full_handle, 1)));
    seeds.push(seed(
        3,
        &handle_record(HandleKind::Withdrawal, full_handle, 2),
    ));
    // One byte over the cap of every signed record, and one byte over the cap of a handle record.
    seeds.push(over_cap_seed(0, MAX_RECORD_BYTES));
    seeds.push(over_cap_seed(3, MAX_HANDLE_ENTRY_ENCODED));
    let name = HandleIndexKind::Name;
    seeds.push(seed(3, &handle_record(HandleKind::Entry, name, 1)));
    seeds.push(seed(3, &handle_record(HandleKind::Withdrawal, name, 2)));
    seeds
}
