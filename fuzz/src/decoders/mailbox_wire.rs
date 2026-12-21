// SPDX-License-Identifier: AGPL-3.0-only
//! Family F1, `/pigeon/mailbox/1` (ADR 0021 section 2.12): the request, response and registration
//! record decoders of `pigeon-proto`, the one-body check before protobuf, and the two codecs of
//! `pigeon-net` that read a stream of a peer, the node side with its read budget.

use std::sync::Arc;

use libp2p::futures::io::Cursor;
use libp2p::request_response::Codec as _;
use pigeon_net::budget::ByteBudget;
use pigeon_net::mailbox_v1::{
    MailboxV1ClientCodec, MailboxV1Codec, NodeRequest, WireRequest, protocol,
};
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::limits::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
use pigeon_proto::mailbox_v1::{
    ErrorCode, FetchLinkingBundle, Get, Put, Register, RegistrationRecord, Request, ReserveIntro,
    Response, WriteProof,
};
use pigeon_proto::one_body::{check_one_body_field, one_body_contents};

use super::{
    Verdict, breach, check_agreement, check_budget_returned, check_over_budget_read,
    check_read_bound, over_cap_seed, pick, ready, same_bytes, seed,
};

/// The decoders, in selector order.
pub const DECODERS: [&str; 8] = [
    "mailbox_v1::Request::decode",
    "mailbox_v1::Response::decode",
    "mailbox_v1::RegistrationRecord::decode",
    "one_body::one_body_contents",
    "MailboxV1Codec::read_request (budget holds any request)",
    "MailboxV1Codec::read_request (budget of 256 bytes)",
    "MailboxV1ClientCodec::read_response",
    "MailboxV1ClientCodec::read_request",
];

/// A read budget no request reaches.
const LARGE_BUDGET: u64 = 4 * 1024 * 1024;
/// A read budget the requests with a tight cap fit (`pigeon-net`, `caps`: the linking and confirm
/// requests) and the others do not, so the codec answers `OverBudget` to those.
const SMALL_BUDGET: u64 = 256;

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let accepted = match index {
        0 => request(decoder, input),
        1 => response(decoder, input),
        2 => record(decoder, input),
        3 => one_body(decoder, input),
        4 => node_request(decoder, input, LARGE_BUDGET),
        5 => node_request(decoder, input, SMALL_BUDGET),
        6 => client_response(decoder, input),
        _ => client_request(decoder, input),
    };
    Some(Verdict { decoder, accepted })
}

fn request(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(request) = Request::decode(input) else {
        return false;
    };
    match request.encode() {
        Ok(encoded) => same_bytes(decoder, &encoded, input),
        Err(_) => breach("C1", decoder, "an accepted request does not encode"),
    }
    true
}

fn response(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(response) = Response::decode(input) else {
        return false;
    };
    match response.encode() {
        Ok(encoded) => same_bytes(decoder, &encoded, input),
        Err(_) => breach("C1", decoder, "an accepted response does not encode"),
    }
    true
}

fn record(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(record) = RegistrationRecord::decode(input) else {
        return false;
    };
    same_bytes(decoder, &record.encode(), input);
    true
}

/// The envelope is rebuilt from its tag, the minimal length varint and the contents: the one
/// encoding of an envelope with one body.
fn one_body(decoder: &'static str, input: &[u8]) -> bool {
    let contents = one_body_contents(input);
    check_agreement(
        decoder,
        contents.is_ok() == check_one_body_field(input).is_ok(),
        "the one-body check and the contents reader disagree",
    );
    let Ok(contents) = contents else {
        return false;
    };
    let Some(&tag) = input.first() else {
        breach("C1", decoder, "empty bytes were accepted as one body");
    };
    let mut encoded = vec![tag];
    prost::encoding::encode_varint(contents.len() as u64, &mut encoded);
    encoded.extend_from_slice(contents);
    same_bytes(decoder, &encoded, input);
    true
}

/// The node codec over a stream holding `input`, with a read budget of `capacity` bytes.
fn node_request(decoder: &'static str, input: &[u8], capacity: u64) -> bool {
    let budget = ByteBudget::new(capacity);
    let accepted = {
        let mut codec = MailboxV1Codec::new(Arc::clone(&budget));
        let mut stream = Cursor::new(input);
        let read = ready(codec.read_request(&protocol(), &mut stream));
        let consumed = stream.position();
        check_read_bound(decoder, consumed, largest_and_one(MAX_REQUEST_BYTES));
        match read {
            Ok(NodeRequest::Wire {
                wire: WireRequest::Request(request),
                ..
            }) => {
                match request.encode() {
                    Ok(encoded) => same_bytes(decoder, &encoded, input),
                    Err(_) => breach("C1", decoder, "an accepted request does not encode"),
                }
                true
            }
            Ok(NodeRequest::OverBudget) => {
                check_over_budget_read(decoder, consumed);
                false
            }
            Ok(NodeRequest::Wire {
                wire: WireRequest::Refused(_),
                ..
            })
            | Err(_) => false,
        }
    };
    check_budget_returned(decoder, budget.free(), capacity);
    accepted
}

fn client_response(decoder: &'static str, input: &[u8]) -> bool {
    let mut stream = Cursor::new(input);
    let read = ready(MailboxV1ClientCodec.read_response(&protocol(), &mut stream));
    check_read_bound(
        decoder,
        stream.position(),
        largest_and_one(MAX_RESPONSE_BYTES),
    );
    let Ok(response) = read else {
        return false;
    };
    match response.encode() {
        Ok(encoded) => same_bytes(decoder, &encoded, input),
        Err(_) => breach("C1", decoder, "an accepted response does not encode"),
    }
    true
}

fn client_request(decoder: &'static str, input: &[u8]) -> bool {
    let mut stream = Cursor::new(input);
    let read = ready(MailboxV1ClientCodec.read_request(&protocol(), &mut stream));
    check_read_bound(
        decoder,
        stream.position(),
        largest_and_one(MAX_REQUEST_BYTES),
    );
    let Ok(WireRequest::Request(request)) = read else {
        return false;
    };
    match request.encode() {
        Ok(encoded) => same_bytes(decoder, &encoded, input),
        Err(_) => breach("C1", decoder, "an accepted request does not encode"),
    }
    true
}

/// The bound of oracle C2 for this family: the largest message of its direction and one byte more.
/// The caps by first byte of the `/pigeon/mailbox/1` codecs are private to `pigeon-net`, so this
/// family checks the largest message only (`docs/security/fuzzing.md`, oracle C2).
fn largest_and_one(largest: usize) -> u64 {
    largest as u64 + 1
}

/// Requests of every shape the seeds start from: one per field layout, each accepted by the
/// decoder.
fn requests() -> Vec<Request> {
    let mailbox_id = MailboxId::new([0x11; 32]);
    let nonce = ChallengeNonce::new([0x22; 32]);
    vec![
        Request::Get(Get {
            mailbox_id,
            auth_proof: [0x33; 64],
            challenge_nonce: nonce,
        }),
        Request::Put(Put {
            mailbox_id,
            blob: vec![0x44; 96],
            replica: false,
            proof: WriteProof {
                timestamp_ms: 1_700_000_000_000,
                signature: [0x55; 64],
            },
        }),
        Request::ReserveIntro(ReserveIntro {
            account_id: [0x66; 32],
            device_id: 1,
        }),
        Request::Register(Register::without_token(registration_record())),
        Request::FetchLinkingBundle(FetchLinkingBundle {
            account_id: [0x67; 32],
        }),
    ]
}

fn registration_record() -> RegistrationRecord {
    let mut mailbox_public_key = [0x77; 33];
    mailbox_public_key[0] = 0x05;
    let mut write_public_key = [0x78; 33];
    write_public_key[0] = 0x05;
    RegistrationRecord {
        mailbox_public_key,
        version: 1,
        write_public_key,
        signature: [0x79; 64],
    }
}

fn responses() -> Vec<Response> {
    vec![
        Response::Put,
        Response::Register,
        Response::Error(ErrorCode::Denied),
        Response::TimestampRefused {
            node_time_ms: 1_700_000_000_000,
        },
        Response::Get {
            blobs: vec![vec![0x44; 96], vec![0x45; 8]],
        },
        Response::Challenge {
            nonce: ChallengeNonce::new([0x22; 32]),
        },
    ]
}

/// The seeds of the family: the product encoding of each request and response above, under the
/// selector of every decoder that reads it.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let requests: Vec<Vec<u8>> = requests().iter().filter_map(|r| r.encode().ok()).collect();
    let responses: Vec<Vec<u8>> = responses().iter().filter_map(|r| r.encode().ok()).collect();
    let mut seeds = Vec::new();
    for bytes in &requests {
        for index in [0, 3, 4, 5, 7] {
            seeds.push(seed(index, bytes));
        }
    }
    for bytes in &responses {
        for index in [1, 3, 6] {
            seeds.push(seed(index, bytes));
        }
    }
    seeds.push(seed(2, &registration_record().encode()));
    // The largest cap under 1 MiB of the family: any request (the response cap is above it).
    seeds.push(over_cap_seed(0, MAX_REQUEST_BYTES));
    seeds
}
