// SPDX-License-Identifier: AGPL-3.0-only
//! Structural rules of `/pigeon/mailbox/1` (ADR 0021 §2.3 to §2.7, §2.12). No
//! cryptography here: the keys and signatures are fixed bytes.
//!
//! Layout: `roundtrip` (every message survives encode and decode and the
//! bytes are pinned), `fields` (exact lengths, device id, purposes),
//! `limits` (size caps and blob limits) and `canonical` (one value, one
//! encoding).

use prost::Message as _;

use super::{
    AdmissionTokenBytes, ChallengeRequest, CloseLinking, ConfirmIntro, ConfirmLinkingIntro,
    ConfirmMailbox, FetchLinkingBundle, Get, IntroBlobName, IntroBlobNames, IntroQueueKey,
    IntroTicket, LinkingBundleBytes, MailboxBlobDigest, MailboxBlobDigests, MailboxV1Error, Put,
    PutIntro, ReadIntro, Register, RegistrationRecord, Request, ReserveIntro, Response, WriteProof,
    limits::{
        ACCOUNT_ID_BYTES, ADMISSION_TOKEN_BYTES, CHALLENGE_NONCE_BYTES, INTRO_BLOB_NAME_BYTES,
        INTRO_QUEUE_KEY_BYTES, INTRO_TICKET_BYTES, LINKING_BUNDLE_BYTES, MAILBOX_BLOB_DIGEST_BYTES,
        MAILBOX_ID_BYTES, MAILBOX_PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
    },
    wire,
};
use crate::{challenge::ChallengeNonce, mailbox_id::MailboxId};

mod admission_token;
mod blob_names_debug;
mod canonical;
mod confirm;
mod confirm_kinds;
mod fields;
mod first_byte;
mod limits;
mod linking;
mod one_body;
mod response_entries;
mod response_room;
mod roundtrip;

fn mailbox_id() -> MailboxId {
    MailboxId::new([7; MAILBOX_ID_BYTES])
}

fn nonce() -> ChallengeNonce {
    ChallengeNonce::new([8; CHALLENGE_NONCE_BYTES])
}

fn curve_key(fill: u8) -> [u8; MAILBOX_PUBLIC_KEY_BYTES] {
    let mut key = [fill; MAILBOX_PUBLIC_KEY_BYTES];
    key[0] = 0x05;
    key
}

fn record() -> RegistrationRecord {
    RegistrationRecord {
        mailbox_public_key: curve_key(0x11),
        version: 1,
        write_public_key: curve_key(0x22),
        signature: [0x33; SIGNATURE_BYTES],
    }
}

fn register() -> Register {
    Register::without_token(record())
}

/// A token whose bytes no other value of the tests shares, so a printed byte
/// of it is told apart.
const TOKEN_FILL: u8 = 0xEE;

fn token() -> AdmissionTokenBytes {
    AdmissionTokenBytes::from_array(&[TOKEN_FILL; ADMISSION_TOKEN_BYTES])
}

fn register_with_token() -> Register {
    Register {
        record: record(),
        admission_token: Some(token()),
    }
}

fn put() -> Put {
    Put {
        mailbox_id: mailbox_id(),
        blob: vec![0xAA; 16],
        replica: false,
        proof: WriteProof {
            timestamp_ms: 1_761_300_000_000,
            signature: [0x44; SIGNATURE_BYTES],
        },
    }
}

fn get() -> Get {
    Get {
        mailbox_id: mailbox_id(),
        auth_proof: [0x55; SIGNATURE_BYTES],
        challenge_nonce: nonce(),
    }
}

fn reserve_intro() -> ReserveIntro {
    ReserveIntro {
        account_id: [0xA0; ACCOUNT_ID_BYTES],
        device_id: 3,
    }
}

fn put_intro() -> PutIntro {
    PutIntro {
        account_id: [0xA0; ACCOUNT_ID_BYTES],
        device_id: 3,
        ticket: IntroTicket::new([0x66; INTRO_TICKET_BYTES]),
        blob: vec![0xBB; 16],
    }
}

fn read_intro() -> ReadIntro {
    ReadIntro {
        account_id: [0xA0; ACCOUNT_ID_BYTES],
        device_id: 3,
        auth_proof: [0x77; SIGNATURE_BYTES],
        challenge_nonce: nonce(),
    }
}

fn linking_bundle() -> LinkingBundleBytes {
    LinkingBundleBytes::new([0x5A; LINKING_BUNDLE_BYTES])
}

fn fetch_linking_bundle() -> FetchLinkingBundle {
    FetchLinkingBundle {
        account_id: [0xB0; ACCOUNT_ID_BYTES],
    }
}

fn close_linking() -> CloseLinking {
    CloseLinking {
        account_id: [0xB0; ACCOUNT_ID_BYTES],
        auth_proof: [0x88; SIGNATURE_BYTES],
        challenge_nonce: nonce(),
    }
}

/// The names `1, 2, ..., count` (first byte), strictly ascending.
fn ascending_names(count: usize) -> Vec<IntroBlobName> {
    (1..=count)
        .map(|index| {
            let mut name = [0_u8; INTRO_BLOB_NAME_BYTES];
            name[0] = u8::try_from(index).expect("at most 255 names in a test");
            IntroBlobName::new(name)
        })
        .collect()
}

fn confirm_linking_intro() -> ConfirmLinkingIntro {
    ConfirmLinkingIntro {
        account_id: [0xB0; ACCOUNT_ID_BYTES],
        names: IntroBlobNames::new(ascending_names(2)).expect("two ascending names"),
        auth_proof: [0x99; SIGNATURE_BYTES],
        challenge_nonce: nonce(),
    }
}

/// The digests `1, 2, ..., count` (first byte), strictly ascending.
fn ascending_digests(count: usize) -> Vec<MailboxBlobDigest> {
    (1..=count)
        .map(|index| {
            let mut digest = [0_u8; MAILBOX_BLOB_DIGEST_BYTES];
            digest[0] = u8::try_from(index).expect("at most 255 digests in a test");
            MailboxBlobDigest::new(digest)
        })
        .collect()
}

fn confirm_mailbox() -> ConfirmMailbox {
    ConfirmMailbox {
        mailbox_id: mailbox_id(),
        confirm_ts_ms: 1_761_300_000_456,
        digests: MailboxBlobDigests::new(ascending_digests(2)).expect("two ascending digests"),
        signature: [0x9A; SIGNATURE_BYTES],
    }
}

fn confirm_intro() -> ConfirmIntro {
    ConfirmIntro {
        account_id: [0xA0; ACCOUNT_ID_BYTES],
        device_id: 3,
        names: IntroBlobNames::new(ascending_names(2)).expect("two ascending names"),
        auth_proof: [0x9B; SIGNATURE_BYTES],
        challenge_nonce: nonce(),
    }
}

fn intro_queue_key() -> IntroQueueKey {
    IntroQueueKey::new([9; INTRO_QUEUE_KEY_BYTES])
}

/// Every request variant, each valid.
fn all_requests() -> Vec<Request> {
    vec![
        Request::Put(put()),
        Request::Get(get()),
        Request::Challenge(ChallengeRequest::MailboxRead(mailbox_id())),
        Request::Challenge(ChallengeRequest::IntroRead(intro_queue_key())),
        Request::Register(register()),
        Request::Register(register_with_token()),
        Request::ReserveIntro(reserve_intro()),
        Request::PutIntro(put_intro()),
        Request::ReadIntro(read_intro()),
        Request::Challenge(ChallengeRequest::LinkingClose(intro_queue_key())),
        Request::Challenge(ChallengeRequest::NetworkAccess([0x5a; 32])),
        Request::PublishLinkingBundle(linking_bundle()),
        Request::FetchLinkingBundle(fetch_linking_bundle()),
        Request::CloseLinking(close_linking()),
        Request::ConfirmLinkingIntro(confirm_linking_intro()),
        Request::ConfirmMailbox(confirm_mailbox()),
        Request::ConfirmIntro(confirm_intro()),
    ]
}

/// Every response variant, each valid.
fn all_responses() -> Vec<Response> {
    vec![
        Response::Put,
        Response::Get {
            blobs: vec![vec![1; 4], vec![2; 9]],
        },
        Response::Register,
        Response::Challenge { nonce: nonce() },
        Response::ReserveIntro {
            ticket: IntroTicket::new([0x66; INTRO_TICKET_BYTES]),
        },
        Response::PutIntro,
        Response::ReadIntro {
            blobs: vec![vec![3; 5]],
            names: vec![IntroBlobName::new([0x77; INTRO_BLOB_NAME_BYTES])],
        },
        Response::ConfirmLinkingIntro,
        Response::TimestampRefused {
            node_time_ms: 1_761_300_000_123,
        },
        Response::Error(wire::ErrorCode::Denied),
        Response::PublishLinkingBundle,
        Response::FetchLinkingBundle {
            bundle: linking_bundle(),
        },
        Response::CloseLinking,
        Response::ConfirmMailbox,
        Response::ConfirmIntro,
    ]
}

/// `Request` has no `PartialEq` (a `Register` may hold a token, whose type has
/// none): bytes decode to `expected` when the decoded request encodes to
/// the bytes of `expected`. The encoding is injective, every field being
/// written, and `Register` has its own field-by-field tests.
fn assert_decodes_to(bytes: &[u8], expected: &Request) {
    let decoded = Request::decode(bytes).expect("the bytes are a valid request");
    assert_eq!(decoded.encode(), expected.encode());
}

fn request_envelope(body: wire::mailbox_request::Body) -> Vec<u8> {
    wire::MailboxRequest { body: Some(body) }.encode_to_vec()
}

fn response_envelope(body: wire::mailbox_response::Body) -> Vec<u8> {
    wire::MailboxResponse { body: Some(body) }.encode_to_vec()
}

#[test]
fn the_protocol_version_is_the_last_segment_of_the_protocol_id() {
    use super::{PROTOCOL_NAME, PROTOCOL_VERSION};

    let last = PROTOCOL_NAME.rsplit('/').next();
    assert_eq!(last, Some(PROTOCOL_VERSION.to_string().as_str()));
    assert_eq!(PROTOCOL_VERSION, 1);
}

/// A raw `PutRequest` message with `length` bytes in each fixed field named by
/// the caller; the rest are valid.
fn raw_put(mailbox_id: usize, signature: usize) -> Vec<u8> {
    request_envelope(wire::mailbox_request::Body::Put(wire::PutRequest {
        mailbox_id: vec![7; mailbox_id],
        blob: vec![1; 8],
        replica: false,
        timestamp_ms: 5,
        signature: vec![4; signature],
    }))
}

fn decode_request_error(bytes: &[u8]) -> MailboxV1Error {
    Request::decode(bytes).expect_err("the request must be refused")
}

fn decode_response_error(bytes: &[u8]) -> MailboxV1Error {
    Response::decode(bytes).expect_err("the response must be refused")
}
