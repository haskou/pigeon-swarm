// SPDX-License-Identifier: AGPL-3.0-only
//! The confirm proof of ADR 0025 §2.8.3: made by the temporary device key and
//! by nothing else, over the exact bytes `pigeon-proto` builds for one node,
//! the temporary queue, one nonce and one list of names.
//!
//! Every check here is the node's check (`CryptoLinkingConfirmVerifier`):
//! `DeviceAuthSignature::from_bytes`, then `DeviceAuthPublicKey::verify` over
//! `linking_confirm_signed_bytes`, with real keys and real signatures. The
//! known answer of the bytes themselves is tested in `pigeon-proto`.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_v1::limits::MAX_GET_BLOBS;
use pigeon_proto::mailbox_v1::{
    IntroBlobName, IntroBlobNames, IntroQueueKey, linking_confirm_signed_bytes,
};

use super::confirm_proof::LinkingConfirmProof;
use super::temporary::TemporaryIdentity;
use super::temporary_device_key::TemporaryDeviceAuthKey;
use super::tests::{identity, sign_bytes, signed};
use super::verified::LINKING_DEVICE_ID;
use crate::device_auth::{DeviceAuthPublicKey, DeviceAuthSignature};
use crate::intro_queue_key::intro_queue_key;
use crate::keys::test_support::with_group_order_added;
use crate::mailbox_proof::MailboxProofError;

const NODE: &[u8] = &[0x12, 0x20, 0xAB, 0xCD, 0xEF, 0x01];
const OTHER_NODE: &[u8] = &[0x12, 0x20, 0xAB, 0xCD, 0xEF, 0x02];

fn nonce(fill: u8) -> ChallengeNonce {
    ChallengeNonce::new([fill; 32])
}

/// `count` names, strictly ascending: the first byte is the index.
fn names(count: usize) -> IntroBlobNames {
    let names = (0..count)
        .map(|index| {
            let mut bytes = [0x5A; 32];
            bytes[0] = u8::try_from(index).expect("at most 64");
            IntroBlobName::new(bytes)
        })
        .collect();
    IntroBlobNames::new(names).expect("a canonical list")
}

/// The queue the node derives for the temporary account (device 1).
fn queue_of(identity: &TemporaryIdentity) -> IntroQueueKey {
    signed(identity).intro_queue_key()
}

fn statement(
    node: &[u8],
    queue: &IntroQueueKey,
    nonce: &ChallengeNonce,
    names: &IntroBlobNames,
) -> Vec<u8> {
    linking_confirm_signed_bytes(node, queue, nonce, names).expect("a valid peer id")
}

/// The node's check, exactly as `CryptoLinkingConfirmVerifier` makes it.
fn verifies(key: &DeviceAuthPublicKey, statement: &[u8], proof: &[u8; 64]) -> bool {
    DeviceAuthSignature::from_bytes(proof)
        .and_then(|signature| key.verify(statement, &signature))
        .is_ok()
}

#[test]
fn a_confirm_of_one_name_verifies_under_the_temporary_device_key() {
    let identity = identity();
    let proof = identity
        .sign_linking_confirm(NODE, &nonce(1), &names(1))
        .expect("proof");
    let signed_bytes = statement(NODE, &queue_of(&identity), &nonce(1), &names(1));
    assert!(verifies(
        signed(&identity).device_auth_public_key(),
        &signed_bytes,
        proof.as_bytes()
    ));
}

#[test]
fn a_confirm_of_the_most_names_verifies_under_the_temporary_device_key() {
    let identity = identity();
    let most = names(MAX_GET_BLOBS);
    let proof = identity
        .sign_linking_confirm(NODE, &nonce(1), &most)
        .expect("proof");
    let signed_bytes = statement(NODE, &queue_of(&identity), &nonce(1), &most);
    assert!(verifies(
        identity.device_auth_public_key(),
        &signed_bytes,
        proof.as_bytes()
    ));
}

#[test]
fn the_signed_queue_is_the_intro_queue_of_the_temporary_account_and_device_1() {
    let identity = identity();
    let proof = identity
        .sign_linking_confirm(NODE, &nonce(1), &names(2))
        .expect("proof");
    let own_queue = intro_queue_key(identity.temporary_id().as_bytes(), LINKING_DEVICE_ID);
    let device_2_queue = intro_queue_key(identity.temporary_id().as_bytes(), 2);
    let key = identity.device_auth_public_key();
    assert!(verifies(
        key,
        &statement(NODE, &own_queue, &nonce(1), &names(2)),
        proof.as_bytes()
    ));
    assert!(!verifies(
        key,
        &statement(NODE, &device_2_queue, &nonce(1), &names(2)),
        proof.as_bytes()
    ));
}

#[test]
fn any_flipped_byte_of_the_statement_fails() {
    let identity = identity();
    let proof = identity
        .sign_linking_confirm(NODE, &nonce(1), &names(3))
        .expect("proof");
    let original = statement(NODE, &queue_of(&identity), &nonce(1), &names(3));
    let key = identity.device_auth_public_key();
    for index in 0..original.len() {
        let mut flipped = original.clone();
        flipped[index] ^= 0x01;
        assert!(
            !verifies(key, &flipped, proof.as_bytes()),
            "byte {index} flipped still verifies"
        );
    }
}

#[test]
fn a_truncated_or_extended_statement_fails() {
    let identity = identity();
    let proof = identity
        .sign_linking_confirm(NODE, &nonce(1), &names(3))
        .expect("proof");
    let original = statement(NODE, &queue_of(&identity), &nonce(1), &names(3));
    let key = identity.device_auth_public_key();
    let mut extended = original.clone();
    extended.push(0);
    assert!(!verifies(
        key,
        &original[..original.len() - 1],
        proof.as_bytes()
    ));
    assert!(!verifies(key, &extended, proof.as_bytes()));
}

#[test]
fn a_confirm_for_another_node_nonce_or_names_fails() {
    let identity = identity();
    let proof = identity
        .sign_linking_confirm(NODE, &nonce(1), &names(2))
        .expect("proof");
    let queue = queue_of(&identity);
    let key = identity.device_auth_public_key();
    for other in [
        statement(OTHER_NODE, &queue, &nonce(1), &names(2)),
        statement(NODE, &queue, &nonce(2), &names(2)),
        statement(NODE, &queue, &nonce(1), &names(1)),
        statement(NODE, &queue, &nonce(1), &names(3)),
    ] {
        assert!(!verifies(key, &other, proof.as_bytes()));
    }
}

#[test]
fn a_confirm_does_not_verify_under_another_temporary_identity() {
    let identity = identity();
    let other = super::tests::identity();
    let proof = identity
        .sign_linking_confirm(NODE, &nonce(1), &names(1))
        .expect("proof");
    let signed_bytes = statement(NODE, &queue_of(&other), &nonce(1), &names(1));
    assert!(!verifies(
        other.device_auth_public_key(),
        &signed_bytes,
        proof.as_bytes()
    ));
}

#[test]
fn a_confirm_by_another_device_key_fails() {
    let identity = identity();
    let queue = queue_of(&identity);
    let intruder = TemporaryDeviceAuthKey::generate();
    let proof = LinkingConfirmProof::sign(&intruder, NODE, &queue, &nonce(1), &names(1))
        .expect("a well-formed proof");
    assert!(!verifies(
        identity.device_auth_public_key(),
        &statement(NODE, &queue, &nonce(1), &names(1)),
        proof.as_bytes()
    ));
}

#[test]
fn a_confirm_by_the_identity_key_instead_of_the_device_key_fails() {
    let identity = identity();
    let signed_bytes = statement(NODE, &queue_of(&identity), &nonce(1), &names(1));
    let signature = sign_bytes(identity.test_signer(), &signed_bytes);
    assert!(!verifies(
        identity.device_auth_public_key(),
        &signed_bytes,
        &signature
    ));
}

#[test]
fn a_close_or_read_proof_for_the_same_node_and_nonce_is_not_a_confirm() {
    let identity = identity();
    let signed_bytes = statement(NODE, &queue_of(&identity), &nonce(1), &names(1));
    let close = identity
        .sign_linking_close(NODE, &nonce(1))
        .expect("close proof");
    let read = identity
        .sign_intro_read(NODE, &nonce(1))
        .expect("read proof");
    let key = identity.device_auth_public_key();
    assert!(!verifies(key, &signed_bytes, close.as_bytes()));
    assert!(!verifies(key, &signed_bytes, read.as_bytes()));
}

#[test]
fn the_second_encoding_of_a_confirm_signature_is_refused() {
    let identity = identity();
    let proof = identity
        .sign_linking_confirm(NODE, &nonce(1), &names(1))
        .expect("proof");
    let signed_bytes = statement(NODE, &queue_of(&identity), &nonce(1), &names(1));
    let second_encoding = with_group_order_added(proof.as_bytes());
    assert_ne!(&second_encoding, proof.as_bytes());
    assert!(!verifies(
        identity.device_auth_public_key(),
        &signed_bytes,
        &second_encoding
    ));
}

#[test]
fn an_empty_or_over_long_peer_id_cannot_sign_a_confirm() {
    let identity = identity();
    for peer in [&[][..], &[7_u8; 256][..]] {
        assert_eq!(
            identity
                .sign_linking_confirm(peer, &nonce(1), &names(1))
                .map(|_| ()),
            Err(MailboxProofError::NodePeerId)
        );
    }
}

#[test]
fn a_peer_id_of_255_bytes_signs_a_confirm_that_verifies() {
    let identity = identity();
    let longest = [7_u8; 255];
    let proof = identity
        .sign_linking_confirm(&longest, &nonce(1), &names(1))
        .expect("proof");
    assert!(verifies(
        identity.device_auth_public_key(),
        &statement(&longest, &queue_of(&identity), &nonce(1), &names(1)),
        proof.as_bytes()
    ));
}
