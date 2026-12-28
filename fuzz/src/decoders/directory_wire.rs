// SPDX-License-Identifier: AGPL-3.0-only
//! Family F2, `/pigeon/directory/0` (ADR 0014): the request, response, device bundle and prekey batch decoders
//! of `pigeon-proto`, and the two codecs of `pigeon-net` that read a stream of a peer, the node side
//! with its read budget.

use std::sync::Arc;

use libp2p::futures::io::Cursor;
use libp2p::request_response::Codec as _;
use pigeon_net::budget::ByteBudget;
use pigeon_net::directory::codec::{
    DirectoryClientCodec, DirectoryCodec, DirectoryNodeRequest, protocol,
};
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::directory::limits::{
    CURVE_PUBLIC_KEY_BYTES, KYBER_PREKEY_BYTES, MAX_DIRECTORY_MESSAGE_BYTES,
    MAX_OPEN_NETWORK_REQUEST_BYTES, ML_KEM_1024_KEY_TYPE,
};
use pigeon_proto::directory::{
    DeviceBundle, DirectoryRequest, DirectoryResponse, ErrorCode, KyberPrekey, OneTimePrekey,
    PrekeyBatch, ProveAccess, RecordKind, SignedPrekey, request_cap, response_cap,
};
use pigeon_proto::identity_records::{MAX_NETWORK_ID_BYTES, NetworkId, PUBLIC_NETWORK_ID};

use super::{
    Verdict, breach, check_agreement, check_budget_returned, check_over_budget_read,
    check_read_bound, disagreement, over_cap_seed, pick, ready, same_bytes, seed,
};

/// The decoders, in selector order.
pub const DECODERS: [&str; 8] = [
    "directory::DirectoryRequest::decode",
    "directory::DirectoryRequest::decode_or_unreadable",
    "directory::DirectoryResponse::decode",
    "directory::DeviceBundle::decode",
    "directory::PrekeyBatch::decode",
    "DirectoryCodec::read_request (budget holds any request)",
    "DirectoryCodec::read_request (budget of 256 bytes)",
    "DirectoryClientCodec::read_response",
];

/// A read budget no request reaches.
const LARGE_BUDGET: u64 = 4 * 1024 * 1024;
/// A read budget the small requests fit and the large ones do not, so the codec answers
/// `OverBudget` to those.
const SMALL_BUDGET: u64 = 256;
/// The first byte of an `OpenNetwork`: field 9, length-delimited.
const OPEN_NETWORK_TAG: u8 = 0x4a;

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let accepted = match index {
        0 => request(decoder, input),
        1 => request_or_unreadable(decoder, input),
        2 => response(decoder, input),
        3 => bundle(decoder, input),
        4 => batch(decoder, input),
        5 => node_request(decoder, input, LARGE_BUDGET),
        6 => node_request(decoder, input, SMALL_BUDGET),
        _ => client_response(decoder, input),
    };
    Some(Verdict { decoder, accepted })
}

fn check_request(decoder: &'static str, request: &DirectoryRequest, input: &[u8]) {
    match request.encode() {
        Ok(encoded) => same_bytes(decoder, &encoded, input),
        Err(_) => breach("C1", decoder, "an accepted request does not encode"),
    }
}

fn request(decoder: &'static str, input: &[u8]) -> bool {
    match DirectoryRequest::decode(input) {
        Ok(DirectoryRequest::Unreadable(_) | DirectoryRequest::UnreadableOpenNetwork(_)) => {
            disagreement(decoder, "decode returned the unreadable form")
        }
        Ok(request) => {
            check_request(decoder, &request, input);
            true
        }
        Err(_) => false,
    }
}

/// The lenient form keeps every refusal but a cap as `Unreadable`, every refusal of an `OpenNetwork`
/// as its own kind, and accepts exactly what the strict form accepts.
fn request_or_unreadable(decoder: &'static str, input: &[u8]) -> bool {
    let strict = DirectoryRequest::decode(input);
    match DirectoryRequest::decode_or_unreadable(input) {
        Ok(
            kept @ (DirectoryRequest::Unreadable(_) | DirectoryRequest::UnreadableOpenNetwork(_)),
        ) => {
            check_agreement(
                decoder,
                strict.is_err(),
                "a request the strict decoder accepts was kept unreadable",
            );
            check_agreement(
                decoder,
                matches!(kept, DirectoryRequest::UnreadableOpenNetwork(_))
                    == (input.first() == Some(&OPEN_NETWORK_TAG)),
                "a refused request does not keep the kind that its first byte names",
            );
            false
        }
        Ok(request) => {
            check_agreement(
                decoder,
                strict.as_ref() == Ok(&request),
                "the lenient decoder accepted what the strict one refuses",
            );
            check_request(decoder, &request, input);
            true
        }
        Err(_) => {
            check_agreement(
                decoder,
                strict.is_err(),
                "the lenient decoder refused what the strict one accepts",
            );
            false
        }
    }
}

fn response(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(response) = DirectoryResponse::decode(input) else {
        return false;
    };
    match response.encode() {
        Ok(encoded) => same_bytes(decoder, &encoded, input),
        Err(_) => breach("C1", decoder, "an accepted response does not encode"),
    }
    true
}

fn bundle(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(bundle) = DeviceBundle::decode(input) else {
        return false;
    };
    match bundle.encode() {
        Ok(encoded) => same_bytes(decoder, &encoded, input),
        Err(_) => breach("C1", decoder, "an accepted bundle does not encode"),
    }
    true
}

fn batch(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(batch) = PrekeyBatch::decode(input) else {
        return false;
    };
    match batch.encode() {
        Ok(encoded) => same_bytes(decoder, &encoded, input),
        Err(_) => breach("C1", decoder, "an accepted batch does not encode"),
    }
    true
}

/// The bound of oracle C2 for this family, by the cap the first byte names: the first byte and at
/// most that cap more; a first byte that names no message is not read past.
fn first_byte_bound(input: &[u8], cap_of: fn(u8) -> Option<usize>) -> u64 {
    match input.first() {
        None => 0,
        Some(&first) => cap_of(first).map_or(1, |cap| cap as u64 + 1),
    }
}

fn node_request(decoder: &'static str, input: &[u8], capacity: u64) -> bool {
    let budget = ByteBudget::new(capacity);
    let accepted = {
        let mut codec = DirectoryCodec::new(Arc::clone(&budget));
        let mut stream = Cursor::new(input);
        let read = ready(codec.read_request(&protocol(), &mut stream));
        let consumed = stream.position();
        let bound = first_byte_bound(input, |first| request_cap(first).ok());
        check_read_bound(decoder, consumed, bound);
        match read {
            Ok(DirectoryNodeRequest::Wire {
                request:
                    DirectoryRequest::Unreadable(_) | DirectoryRequest::UnreadableOpenNetwork(_),
                ..
            })
            | Err(_) => false,
            Ok(DirectoryNodeRequest::Wire { request, .. }) => {
                check_request(decoder, &request, input);
                true
            }
            Ok(DirectoryNodeRequest::OverBudget) => {
                check_over_budget_read(decoder, consumed);
                false
            }
        }
    };
    check_budget_returned(decoder, budget.free(), capacity);
    accepted
}

fn client_response(decoder: &'static str, input: &[u8]) -> bool {
    let mut stream = Cursor::new(input);
    let read = ready(DirectoryClientCodec.read_response(&protocol(), &mut stream));
    let bound = first_byte_bound(input, |first| response_cap(first).ok());
    check_read_bound(decoder, stream.position(), bound);
    let Ok(response) = read else {
        return false;
    };
    match response.encode() {
        Ok(encoded) => same_bytes(decoder, &encoded, input),
        Err(_) => breach("C1", decoder, "an accepted response does not encode"),
    }
    true
}

fn curve_key(fill: u8) -> [u8; CURVE_PUBLIC_KEY_BYTES] {
    let mut key = [fill; CURVE_PUBLIC_KEY_BYTES];
    key[0] = 0x05;
    key
}

fn device_bundle() -> DeviceBundle {
    let mut kyber = Box::new([0x5A; KYBER_PREKEY_BYTES]);
    kyber[0] = ML_KEM_1024_KEY_TYPE;
    DeviceBundle {
        account_id: [0x11; 32],
        device_id: 1,
        version: 1,
        registration_id: 7,
        identity_public_key: curve_key(0x21),
        device_auth_public_key: curve_key(0x22),
        signed_prekey: SignedPrekey {
            id: 1,
            public_key: curve_key(0x23),
            signature: [0x24; 64],
        },
        kyber_prekey: KyberPrekey {
            id: 2,
            public_key: kyber,
            signature: [0x25; 64],
        },
        signature: [0x26; 64],
    }
}

fn one_time_prekey(id: u32) -> OneTimePrekey {
    OneTimePrekey {
        id,
        public_key: curve_key(0x30),
    }
}

fn prekey_batch() -> PrekeyBatch {
    PrekeyBatch {
        account_id: [0x11; 32],
        device_id: 1,
        sequence: 1,
        one_time_prekeys: vec![one_time_prekey(10), one_time_prekey(11)],
        signature: [0x31; 64],
    }
}

/// The seed of a network id the wire takes: 1 to 255 bytes and not the public network.
fn open_network(id: &[u8]) -> DirectoryRequest {
    DirectoryRequest::OpenNetwork {
        network_id: NetworkId::new(id.to_vec()).unwrap_or_else(|_| NetworkId::public()),
    }
}

fn requests() -> Vec<DirectoryRequest> {
    vec![
        DirectoryRequest::ProveAccess(Box::new(ProveAccess {
            account_id: [0x11; 32],
            device_id: 1,
            device_auth_public_key: curve_key(0x22),
            nonce: ChallengeNonce::new([0x27; 32]),
            signature: [0x28; 64],
        })),
        open_network(b"net"),
        open_network(&[0x6e; MAX_NETWORK_ID_BYTES]),
        DirectoryRequest::FetchRecord {
            kind: RecordKind::DeviceList,
            account_id: [0x11; 32],
        },
        DirectoryRequest::FetchBundle {
            account_id: [0x11; 32],
            device_id: 1,
        },
        DirectoryRequest::PublishRecord {
            kind: RecordKind::Profile,
            record: vec![0x0A, 0x02, 0x01, 0x02],
        },
        DirectoryRequest::PublishBundle(Box::new(device_bundle())),
        DirectoryRequest::PublishPrekeys(Box::new(prekey_batch())),
    ]
}

/// The networks `names`, which the wire takes in ascending order only.
fn proven(names: &[&[u8]], incomplete: bool) -> DirectoryResponse {
    DirectoryResponse::ProveAccess {
        networks: names
            .iter()
            .filter_map(|name| NetworkId::new(name.to_vec()).ok())
            .collect(),
        incomplete,
    }
}

fn responses() -> Vec<DirectoryResponse> {
    vec![
        DirectoryResponse::OpenNetwork,
        proven(&[], false),
        proven(&[b"net", PUBLIC_NETWORK_ID], false),
        proven(&[PUBLIC_NETWORK_ID], true),
        DirectoryResponse::PublishRecord { version: 3 },
        DirectoryResponse::PublishPrekeys {
            stored: 2,
            rejected: 1,
        },
        DirectoryResponse::Error {
            code: ErrorCode::Stale,
            current: Some(3),
        },
        DirectoryResponse::FetchRecord {
            record: vec![0x0A, 0x02, 0x01, 0x02],
        },
        DirectoryResponse::FetchBundle {
            bundle: Box::new(device_bundle()),
            one_time_prekey: Some(one_time_prekey(10)),
        },
    ]
}

/// The seeds of the family: the product encoding of each value above, under every decoder that
/// reads it.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for bytes in requests()
        .iter()
        .filter_map(|request| request.encode().ok())
    {
        for index in [0, 1, 5, 6] {
            seeds.push(seed(index, &bytes));
        }
    }
    for bytes in responses()
        .iter()
        .filter_map(|response| response.encode().ok())
    {
        for index in [2, 7] {
            seeds.push(seed(index, &bytes));
        }
    }
    if let Ok(bytes) = device_bundle().encode() {
        seeds.push(seed(3, &bytes));
    }
    if let Ok(bytes) = prekey_batch().encode() {
        seeds.push(seed(4, &bytes));
    }
    // An `OpenNetwork` one byte over its cap, and one that names the public network.
    let mut public = vec![OPEN_NETWORK_TAG, 8, 0x0A, 6];
    public.extend(PUBLIC_NETWORK_ID);
    let mut over = vec![0xFF; MAX_OPEN_NETWORK_REQUEST_BYTES + 1];
    over[0] = OPEN_NETWORK_TAG;
    for bytes in [public, over] {
        for index in [0, 1, 5] {
            seeds.push(seed(index, &bytes));
        }
    }
    // The largest cap of the family: any message of the node codec.
    seeds.push(over_cap_seed(5, MAX_DIRECTORY_MESSAGE_BYTES));
    seeds
}
