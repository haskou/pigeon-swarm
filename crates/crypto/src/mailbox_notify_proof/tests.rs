// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox subscribe with real keys and real signatures (ADR 0036 rule 3).
//! The frozen vectors, with an independent oracle, are in
//! `tests/it/notify_proof_vectors.rs`.

use super::*;
use crate::mailbox_read_proof::MailboxReadProof;
use crate::mailbox_write_key::MailboxWriteKey;

const PEER: &[u8] = &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0xaa, 0xbb];

fn mailbox_key() -> MailboxKey {
    MailboxKey::generate_for_tests().expect("mailbox key")
}

fn public(key: &MailboxKey) -> MailboxPublicKey {
    key.public_key().expect("public key")
}

/// The subscribe in the 96 bytes a client writes, read back through the one
/// layout of `pigeon-proto`.
fn read_back(bytes: &[u8]) -> MailboxNotifySubscribe {
    let layout = MailboxNotifyLayout::from_array(bytes.try_into().expect("96 bytes"));
    MailboxNotifySubscribe::from_wire(&layout).expect("a signature")
}

/// The 96 bytes a client writes for `subscribe`.
fn written(subscribe: &MailboxNotifySubscribe) -> [u8; 96] {
    subscribe.to_wire().encode()
}

fn nonce(seed: u8) -> ChallengeNonce {
    ChallengeNonce::new([seed; 32])
}

/// A subscribe for `mailbox_id` carrying the signature of `key` over the whole
/// message `signed`. By the scalar: the typed signer admits no other domain.
fn subscribe_over(
    key: &MailboxKey,
    mailbox_id: &MailboxId,
    signed: &[u8],
) -> MailboxNotifySubscribe {
    let mut bytes = mailbox_id.as_bytes().to_vec();
    bytes.extend_from_slice(&key.scalar().sign_whole_message(signed).expect("sign"));
    read_back(&bytes)
}

/// The signed bytes of the subscribe under another `domain`, same layout.
fn signed_under(domain: &[u8], mailbox_id: &MailboxId) -> Vec<u8> {
    let fields =
        node_bound_fields(PEER, &[mailbox_id.as_bytes(), nonce(1).as_bytes()]).expect("bytes");
    [domain, &fields].concat()
}

#[test]
fn the_signed_bytes_are_the_domain_the_peer_id_the_mailbox_id_and_the_nonce() {
    let id = MailboxId::new([5; 32]);
    let fields = MailboxNotifySubscribe::signed_fields(PEER, &id, &nonce(9)).expect("bytes");
    let signed = [MAILBOX_NOTIFY_DOMAIN.as_bytes(), &fields].concat();
    assert_eq!(&signed[..24], b"pigeon.mailbox-notify.v1");
    assert_eq!(signed[24], 8);
    assert_eq!(&signed[25..33], PEER);
    assert_eq!(signed[33..65], [5; 32]);
    assert_eq!(signed[65..], [9; 32]);
    assert_eq!(signed.len(), 24 + 1 + PEER.len() + 64);
}

#[test]
fn a_signed_subscribe_names_the_mailbox_of_its_key_and_verifies_under_it() {
    let key = mailbox_key();
    let subscribe = MailboxNotifySubscribe::sign(&key, PEER, &nonce(1)).expect("sign");
    assert_eq!(*subscribe.mailbox_id(), public(&key).mailbox_id());
    assert_eq!(subscribe.verify(&public(&key), PEER, &nonce(1)), Ok(()));
}

#[test]
fn a_subscribe_is_refused_under_another_key_or_the_stand_in_key() {
    let subscribe = MailboxNotifySubscribe::sign(&mailbox_key(), PEER, &nonce(1)).expect("sign");
    for (other, name) in [
        (public(&mailbox_key()), "another mailbox key"),
        (
            MailboxPublicKey::stand_in().expect("stand-in"),
            "the stand-in key",
        ),
    ] {
        assert_eq!(
            subscribe.verify(&other, PEER, &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "{name}"
        );
    }
}

/// The key names the mailbox, so only the signature can refuse these.
#[test]
fn a_subscribe_is_refused_for_another_node_or_nonce() {
    let key = mailbox_key();
    let subscribe = MailboxNotifySubscribe::sign(&key, PEER, &nonce(1)).expect("sign");
    let refused = Err(MailboxProofError::InvalidSignature);
    assert_eq!(
        subscribe.verify(&public(&key), &PEER[..7], &nonce(1)),
        refused,
        "another node"
    );
    assert_eq!(
        subscribe.verify(&public(&key), PEER, &nonce(2)),
        refused,
        "another nonce"
    );
}

/// The signature holds over the bytes, so only the key-to-mailbox check can
/// refuse it: a key may not subscribe to a mailbox it does not own.
#[test]
fn a_valid_signature_for_a_mailbox_the_key_does_not_name_is_refused() {
    let key = mailbox_key();
    let other_mailbox = MailboxId::new([7; 32]);
    let signed = signed_under(MAILBOX_NOTIFY_DOMAIN.as_bytes(), &other_mailbox);
    let fields =
        MailboxNotifySubscribe::signed_fields(PEER, &other_mailbox, &nonce(1)).expect("bytes");
    let subscribe = subscribe_over(&key, &other_mailbox, &signed);
    assert_eq!(
        public(&key).verify(MAILBOX_NOTIFY_DOMAIN, &fields, &subscribe.proof),
        Ok(()),
        "the signature itself holds"
    );
    assert_eq!(
        subscribe.verify(&public(&key), PEER, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_read_proof_of_the_same_key_node_and_nonce_is_no_subscribe() {
    let key = mailbox_key();
    let read = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("read proof");
    let mut bytes = public(&key).mailbox_id().as_bytes().to_vec();
    bytes.extend_from_slice(read.as_bytes());
    let subscribe = read_back(&bytes);
    assert_eq!(
        subscribe.verify(&public(&key), PEER, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_signature_over_another_domain_by_the_same_key_is_refused() {
    let key = mailbox_key();
    let id = public(&key).mailbox_id();
    let mut next_version = MAILBOX_NOTIFY_DOMAIN.as_bytes().to_vec();
    *next_version.last_mut().expect("not empty") = b'2';
    for other_domain in [
        &b"pigeon.mailbox-read.v1"[..],
        b"pigeon.mailbox-keys.v1",
        b"pigeon.mailbox-confirm.v1",
        b"pigeon.intro-notify.v1",
        next_version.as_slice(),
    ] {
        let subscribe = subscribe_over(&key, &id, &signed_under(other_domain, &id));
        assert_eq!(
            subscribe.verify(&public(&key), PEER, &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "{}",
            other_domain.escape_ascii()
        );
    }
    let own = subscribe_over(
        &key,
        &id,
        &signed_under(MAILBOX_NOTIFY_DOMAIN.as_bytes(), &id),
    );
    assert_eq!(own.verify(&public(&key), PEER, &nonce(1)), Ok(()));
}

#[test]
fn a_write_key_signature_over_the_subscribe_bytes_is_refused() {
    let key = mailbox_key();
    let id = public(&key).mailbox_id();
    let write_key = MailboxWriteKey::generate_for_tests().expect("write key");
    let signed = signed_under(MAILBOX_NOTIFY_DOMAIN.as_bytes(), &id);
    let mut bytes = id.as_bytes().to_vec();
    bytes.extend_from_slice(
        &write_key
            .scalar()
            .sign_whole_message(&signed)
            .expect("sign"),
    );
    let subscribe = read_back(&bytes);
    assert_eq!(
        subscribe.verify(&public(&key), PEER, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn the_subscribe_bytes_are_the_mailbox_id_then_the_signature_and_read_back() {
    let key = mailbox_key();
    let subscribe = MailboxNotifySubscribe::sign(&key, PEER, &nonce(1)).expect("sign");
    let bytes = written(&subscribe);
    assert_eq!(bytes[..32], *public(&key).mailbox_id().as_bytes());
    assert_eq!(bytes[32..], *subscribe.proof.as_bytes());
    assert_eq!(read_back(&bytes), subscribe);
}

#[test]
fn a_flipped_bit_in_any_subscribe_byte_is_refused() {
    let key = mailbox_key();
    let bytes = written(&MailboxNotifySubscribe::sign(&key, PEER, &nonce(1)).expect("sign"));
    for index in 0..bytes.len() {
        let mut damaged = bytes;
        damaged[index] ^= 0x01;
        let subscribe = read_back(&damaged);
        assert_eq!(
            subscribe.verify(&public(&key), PEER, &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "byte {index}"
        );
    }
}

/// Wiring: signing and verifying pass the peer id through the length rule
/// (its case table lives in the `limits` module of `pigeon-proto`).
#[test]
fn signing_and_verifying_refuse_a_peer_id_outside_the_length_rule() {
    let key = mailbox_key();
    let subscribe = MailboxNotifySubscribe::sign(&key, PEER, &nonce(1)).expect("sign");
    assert_eq!(
        MailboxNotifySubscribe::sign(&key, &[], &nonce(1)),
        Err(MailboxProofError::NodePeerId)
    );
    assert_eq!(
        subscribe.verify(&public(&key), &[1_u8; 256], &nonce(1)),
        Err(MailboxProofError::NodePeerId)
    );
}
