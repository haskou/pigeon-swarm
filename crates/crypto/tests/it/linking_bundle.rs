// SPDX-License-Identifier: AGPL-3.0-only
//! The linking bundle across `pigeon-proto` and `pigeon-crypto` (ADR 0025
//! sections 2.2, 2.3, 2.5, 2.6.2 and 2.6.5): a bundle signed by a real
//! `TemporaryIdentity` travels the wire messages and verifies on the far side,
//! and three refusals (a foreign signer, a hash mismatch, a
//! non-canonical key) each fail `VerifiedLinkingBundle::verify`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, UNIX_EPOCH};

use pigeon_crypto::identity_records::linking_bundle::bundle::LinkingBundle;
use pigeon_crypto::identity_records::linking_bundle::error::LinkingBundleError;
use pigeon_crypto::identity_records::linking_bundle::temporary::{
    TemporaryIdentity, sign_linking_bundle,
};
use pigeon_crypto::identity_records::linking_bundle::verified::{
    LINKING_DEVICE_ID, VerifiedLinkingBundle,
};
use pigeon_crypto::intro_queue_key::intro_queue_key;
use pigeon_platform::clock::FixedClock;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_v1::{
    ChallengeRequest, CloseLinking, FetchLinkingBundle, LinkingBundleBytes, Request, Response,
};

const CREATED_AT_MS: u64 = 1_761_300_000_000;
const NODE: &[u8] = &[0x12, 0x20, 0xAA, 0xBB, 0xCC, 0xDD];

/// The platform test double at the creation time of every bundle here.
fn clock() -> FixedClock {
    FixedClock::at(UNIX_EPOCH + Duration::from_millis(CREATED_AT_MS))
}

fn temporary() -> TemporaryIdentity {
    TemporaryIdentity::generate(&clock()).expect("a temporary identity")
}

fn signed(identity: &TemporaryIdentity) -> VerifiedLinkingBundle {
    sign_linking_bundle(identity, CREATED_AT_MS).expect("a signed bundle")
}

fn verify(bytes: &[u8]) -> Result<VerifiedLinkingBundle, LinkingBundleError> {
    LinkingBundle::parse(bytes).and_then(VerifiedLinkingBundle::verify)
}

#[test]
fn a_published_bundle_survives_the_wire_and_verifies_on_the_node() {
    let identity = temporary();
    let bundle = signed(&identity);
    let bytes = Request::PublishLinkingBundle(bundle.to_wire())
        .encode()
        .expect("encodes");
    let Request::PublishLinkingBundle(received) = Request::decode(&bytes).expect("decodes") else {
        panic!("a publish request");
    };
    let on_node = verify(received.as_bytes()).expect("the node verifies it");
    assert_eq!(on_node.temporary_id(), &identity.temporary_id());
    assert_eq!(on_node.as_bytes(), bundle.as_bytes());
}

fn fetched(bundle: &VerifiedLinkingBundle) -> LinkingBundleBytes {
    let response = Response::FetchLinkingBundle {
        bundle: bundle.to_wire(),
    }
    .encode()
    .expect("encodes");
    let Response::FetchLinkingBundle { bundle: fetched } =
        Response::decode(&response).expect("decodes")
    else {
        panic!("a fetch response");
    };
    fetched
}

#[test]
fn a_fetched_bundle_is_the_published_bytes() {
    let bundle = signed(&temporary());
    assert_eq!(fetched(&bundle).as_bytes(), bundle.as_bytes());
}

#[test]
fn a_fetch_request_names_the_temporary_account_and_survives_the_wire() {
    let identity = temporary();
    let fetch = Request::FetchLinkingBundle(FetchLinkingBundle {
        account_id: *identity.temporary_id().as_bytes(),
    });
    // `Request` has no `PartialEq`: the decoded request encodes to the same bytes.
    let decoded = Request::decode(&fetch.encode().expect("encodes")).expect("decodes");
    assert_eq!(decoded.encode(), fetch.encode());
}

#[test]
fn a_fetched_bundle_matches_the_code_of_the_invitation() {
    let identity = temporary();
    let bundle = signed(&identity);
    let checked = VerifiedLinkingBundle::verify_for_code(
        LinkingBundle::parse(fetched(&bundle).as_bytes()).expect("parses"),
        identity.temporary_id().as_bytes(),
        &bundle.fingerprint(),
    )
    .expect("the existing device accepts the bundle the code names");
    assert_eq!(checked.fingerprint(), bundle.fingerprint());
}

#[test]
fn a_close_request_carries_a_proof_that_verifies_against_the_stored_bundle() {
    let identity = temporary();
    let stored = signed(&identity);
    let nonce = ChallengeNonce::new([0x42; 32]);
    let proof = identity.sign_linking_close(NODE, &nonce).expect("proof");
    let request = Request::CloseLinking(CloseLinking {
        account_id: *identity.temporary_id().as_bytes(),
        auth_proof: *proof.as_bytes(),
        challenge_nonce: nonce,
    });
    let Request::CloseLinking(received) =
        Request::decode(&request.encode().expect("encodes")).expect("decodes")
    else {
        panic!("a close request");
    };
    let received_proof = pigeon_crypto::identity_records::linking_bundle::close_proof::LinkingCloseProof::from_bytes(
        &received.auth_proof,
    )
    .expect("64 bytes");
    assert_eq!(&received.account_id, stored.temporary_id().as_bytes());
    assert_eq!(
        received_proof.verify(&stored, NODE, &received.challenge_nonce),
        Ok(())
    );
}

#[test]
fn the_linking_close_challenge_is_bound_to_the_queue_of_device_one() {
    let identity = temporary();
    let bundle = signed(&identity);
    let queue = intro_queue_key(identity.temporary_id().as_bytes(), LINKING_DEVICE_ID);
    assert_eq!(bundle.intro_queue_key(), queue);
    assert_ne!(
        bundle.intro_queue_key(),
        intro_queue_key(identity.temporary_id().as_bytes(), 2),
        "another device id names another queue"
    );
    let request = Request::Challenge(ChallengeRequest::LinkingClose(queue));
    let decoded = Request::decode(&request.encode().expect("encodes")).expect("decodes");
    assert_eq!(decoded.encode(), request.encode());
}

#[test]
fn a_bundle_signed_by_a_foreign_key_fails_verify() {
    let identity = temporary();
    let foreign = temporary();
    let mut bytes = *signed(&identity).as_bytes();
    // The foreign identity's signature over its own bundle, spliced under this
    // bundle's fields.
    bytes[1817..].copy_from_slice(&signed(&foreign).as_bytes()[1817..]);
    assert_eq!(
        verify(&bytes).err(),
        Some(LinkingBundleError::InvalidSignature)
    );
}

#[test]
fn a_hash_mismatch_between_the_code_account_and_the_key_fails() {
    let named = temporary();
    let served = signed(&temporary());
    let result = VerifiedLinkingBundle::verify_for_code(
        LinkingBundle::parse(served.as_bytes()).expect("parses"),
        named.temporary_id().as_bytes(),
        &served.fingerprint(),
    );
    assert_eq!(result.err(), Some(LinkingBundleError::AccountMismatch));
}

#[test]
fn a_non_canonical_key_encoding_fails_verify() {
    let mut bytes = *signed(&temporary()).as_bytes();
    bytes[1 + 32] |= 0x80; // bit 255 of the identity key's coordinate
    assert_eq!(verify(&bytes).err(), Some(LinkingBundleError::InvalidKey));
}

#[test]
fn a_bundle_of_the_wrong_size_never_reaches_the_wire_type() {
    let bytes = signed(&temporary()).as_bytes().to_vec();
    assert_eq!(
        LinkingBundle::parse(&bytes[..1880]).err(),
        Some(LinkingBundleError::Length)
    );
    let mut longer = bytes;
    longer.push(0);
    assert_eq!(
        LinkingBundle::parse(&longer).err(),
        Some(LinkingBundleError::Length)
    );
    let _: fn([u8; 1881]) -> LinkingBundleBytes = LinkingBundleBytes::new;
}
