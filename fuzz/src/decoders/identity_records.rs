// SPDX-License-Identifier: AGPL-3.0-only
//! Family F3, the signed identity records of spec section 3.1 (`IdentityDoc`, `DeviceList`,
//! `Profile`) in their protobuf form: every verifier of `pigeon-crypto`, the record gates of the
//! node and the own-list reader of `pigeon-core` decode them with these three decoders first. A
//! record is signed and hashed over these bytes, so a second encoding of one value would be a
//! second signature input.

use pigeon_proto::identity_records::{
    CLASSICAL_SIGNATURE_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceList, DeviceState,
    Extension, IDENTITY_PQ_PUBLIC_KEY_BYTES, IDENTITY_PUBLIC_KEY_BYTES, IdentityDoc,
    MAX_RECORD_BYTES, NetworkId, POST_QUANTUM_SIGNATURE_BYTES, Profile, RecordExtras,
    RecordSignature, Signed,
};

use super::{Verdict, breach, over_cap_seed, pick, same_bytes, seed};

/// The decoders, in selector order.
pub const DECODERS: [&str; 3] = [
    "identity_records::Signed<IdentityDoc>::decode",
    "identity_records::Signed<DeviceList>::decode",
    "identity_records::Signed<Profile>::decode",
];

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let encoded = match index {
        0 => Signed::<IdentityDoc>::decode(input).map(|record| record.encode()),
        1 => Signed::<DeviceList>::decode(input).map(|record| record.encode()),
        _ => Signed::<Profile>::decode(input).map(|record| record.encode()),
    };
    let accepted = match encoded {
        Ok(Ok(encoded)) => {
            same_bytes(decoder, &encoded, input);
            true
        }
        Ok(Err(_)) => breach("C1", decoder, "an accepted record does not encode"),
        Err(_) => false,
    };
    Some(Verdict { decoder, accepted })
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

/// The seeds of the family: one record of each kind, in its product encoding.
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
    // The cap of every signed record.
    seeds.push(over_cap_seed(0, MAX_RECORD_BYTES));
    seeds
}
