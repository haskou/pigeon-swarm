// SPDX-License-Identifier: AGPL-3.0-only
//! The read of the own intro queue against a node that answers what the real
//! node never would (ADR 0021 sections 2.7 and 2.12): too many blobs, too many
//! blob bytes, an answer past the response cap, and names that belong to other
//! bytes. The answers are hand-built protobuf bytes written by
//! `support::raw_mailbox_responder` over a real libp2p connection, because the
//! real node's encoder validates and cannot emit them.
//!
//! The reader of the client takes each answer through the capped codec of
//! `pigeon_net::mailbox_v1`: the response cap, then the entry walk (at most 64
//! blobs, before protobuf), then the blob byte total of 1 MiB after the parse.
//! A refused answer is an error of the request and returns no blob.
//!
//! The profile is a real one (the proof is signed by its device key); the
//! responder checks no proof, so these tests say nothing about who may read.

use pigeon_platform::error_chain::chain_text;
use pigeon_proto::mailbox_v1::{
    ErrorCode, IntroBlobName, IntroBlobNames,
    limits::{MAX_BLOB_BYTES, MAX_GET_BLOBS, MAX_RESPONSE_BYTES},
};
use pigeon_sdk::{
    Profile,
    error::TransportError,
    port::{IntroNode as _, OwnIntroQueue},
};

use crate::support::{self, raw_mailbox_responder::RawMailboxResponder};

const PASSWORD: &str = "intro misbehaving peer test password";

/// `MailboxResponse.read_intro` (field 8, wire type 2).
const READ_INTRO_TAG: u8 = (8 << 3) | 2;
/// `ReadIntroResponse.blobs` (field 1, wire type 2).
const BLOB_TAG: u8 = (1 << 3) | 2;
/// `ReadIntroResponse.names` (field 2, wire type 2).
const NAME_TAG: u8 = (2 << 3) | 2;

/// A protobuf varint.
fn varint(mut value: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let low = u8::try_from(value & 0x7f).unwrap();
        value >>= 7;
        if value == 0 {
            bytes.push(low);
            return bytes;
        }
        bytes.push(low | 0x80);
    }
}

/// One length-delimited field.
fn field(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut field = vec![tag];
    field.extend(varint(bytes.len()));
    field.extend_from_slice(bytes);
    field
}

/// The bytes of an answer to a read of an intro queue: the blobs, then one
/// name of 32 bytes per entry of `names`, in the order the encoder writes them.
fn read_intro_answer(blobs: &[Vec<u8>], names: &[[u8; 32]]) -> Vec<u8> {
    let mut body = Vec::new();
    for blob in blobs {
        body.extend(field(BLOB_TAG, blob));
    }
    for name in names {
        body.extend(field(NAME_TAG, name));
    }
    field(READ_INTRO_TAG, &body)
}

/// What a read of the own queue of a real profile gives against a responder
/// that answers it with `answer`.
async fn read_against(answer: Vec<u8>) -> Result<Vec<Vec<u8>>, TransportError> {
    let responder = RawMailboxResponder::start(answer).await;
    crate::support::type_node(responder.address());
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create_in(
        &directory.path().join("reader.db"),
        PASSWORD.as_bytes(),
        pigeon_crypto::mothers::provisioning_a(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let mut node = crate::support::connect_outbound(responder.address())
        .await
        .unwrap();
    node.read_own_intro(
        &OwnIntroQueue::of(&profile),
        profile.intro_signer_for_test().unwrap(),
    )
    .await
}

/// Why the client refused an answer, as the chain text of the failed request.
/// The last level is the `Display` of the `MailboxV1Error` of the codec, which
/// names a limit and a count and never any byte of the answer.
fn refusal_of(result: &Result<Vec<Vec<u8>>, TransportError>) -> String {
    match result {
        Err(error @ TransportError::Request(cause)) => {
            assert!(
                cause
                    .inner()
                    .downcast_ref::<libp2p::request_response::OutboundFailure>()
                    .is_some(),
                "the cause is the typed libp2p failure: {error:?}"
            );
            chain_text(error)
        }
        other => panic!("the answer was not refused as a failed request: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_read_answer_inside_the_bounds_is_returned_as_it_is() {
    let blobs = vec![vec![1; 100], vec![2; 100]];
    let answer = read_intro_answer(&blobs, &[[5; 32], [6; 32]]);

    let result = read_against(answer).await;

    assert_eq!(result, Ok(blobs));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_read_answer_of_65_blobs_is_refused_and_returns_nothing() {
    let blobs = vec![vec![1_u8]; MAX_GET_BLOBS + 1];
    let names = vec![[0_u8; 32]; MAX_GET_BLOBS + 1];

    let result = read_against(read_intro_answer(&blobs, &names)).await;

    assert!(
        refusal_of(&result).contains("65 blobs exceed the limit"),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_read_answer_over_1_mib_of_blob_bytes_under_the_response_cap_is_refused() {
    // 4 x 256 KiB and one byte more: 1 MiB and 1 byte of blobs, in an answer
    // that is still below the response cap, so only the total of the blob
    // bytes (checked after the parse) refuses it.
    let mut blobs = vec![vec![3_u8; MAX_BLOB_BYTES]; 4];
    blobs.push(vec![4_u8]);
    let answer = read_intro_answer(&blobs, &[[0_u8; 32]; 5]);
    assert!(answer.len() < MAX_RESPONSE_BYTES);

    let result = read_against(answer).await;

    assert!(
        refusal_of(&result).contains("blobs of 1048577 bytes exceed the response limit"),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_read_answer_over_the_response_cap_is_refused() {
    let blobs = vec![vec![5_u8; MAX_BLOB_BYTES]; 6];
    let answer = read_intro_answer(&blobs, &[[0_u8; 32]; 6]);
    assert!(answer.len() > MAX_RESPONSE_BYTES);

    let result = read_against(answer).await;

    // The reader took the cap and one byte more, not the whole answer.
    let expected = format!(
        "encoded message of {} bytes exceeds the limit of {MAX_RESPONSE_BYTES} bytes",
        MAX_RESPONSE_BYTES + 1
    );
    assert!(refusal_of(&result).contains(&expected), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_names_a_node_sends_with_intro_blobs_are_not_returned() {
    // Names that are the name of no blob here: a client that took them over
    // would hand them on as the identity of these bytes.
    let blobs = vec![vec![7; 64], vec![8; 64], vec![9; 64]];
    let answer = read_intro_answer(&blobs, &[[0xaa; 32], [0xbb; 32], [0xcc; 32]]);

    let result = read_against(answer).await;

    assert_eq!(result, Ok(blobs));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_confirm_a_node_refuses_is_an_error_and_never_a_success() {
    // The responder answers the challenge and refuses every confirm with
    // `DENIED`, as a node does that does not serve the device: the receiver must
    // see a failed confirm and keep the blob due, not believe it was deleted.
    let responder = RawMailboxResponder::start(Vec::new()).await;
    crate::support::type_node(responder.address());
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create_in(
        &directory.path().join("confirmer.db"),
        PASSWORD.as_bytes(),
        pigeon_crypto::mothers::provisioning_a(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let mut node = crate::support::connect_outbound(responder.address())
        .await
        .unwrap();
    let names = IntroBlobNames::new(vec![IntroBlobName::new([9; 32])]).unwrap();

    let result = node
        .confirm_own_intro(
            &OwnIntroQueue::of(&profile),
            &names,
            profile.intro_signer_for_test().unwrap(),
        )
        .await;

    assert_eq!(result, Err(TransportError::Rejected(ErrorCode::Denied)));
}
