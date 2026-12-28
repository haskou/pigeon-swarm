// SPDX-License-Identifier: AGPL-3.0-only
//! The read proof with real keys and real signatures (ADR 0021 section 2.4).
//! The frozen vectors, with an independent oracle, are in
//! `tests/it/mailbox_proof_vectors.rs`.

use super::*;
use crate::mailbox_scalar::CurveScalar;
use crate::mailbox_write_key::MailboxWriteKey;

const PEER: &[u8] = &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0xaa, 0xbb];

fn mailbox_key() -> MailboxKey {
    MailboxKey::generate_for_tests().expect("mailbox key")
}

fn public(key: &MailboxKey) -> MailboxPublicKey {
    key.public_key().expect("public key")
}

fn nonce(seed: u8) -> ChallengeNonce {
    ChallengeNonce::new([seed; 32])
}

/// A proof carrying the signature of `scalar` over the whole message `signed`.
/// By the scalar: the typed signer admits no other domain.
fn proof_over(scalar: &CurveScalar, signed: &[u8]) -> MailboxReadProof {
    MailboxReadProof::from_bytes(&scalar.sign_whole_message(signed).expect("sign"))
        .expect("64 bytes")
}

#[test]
fn the_signed_bytes_are_the_domain_the_peer_id_the_mailbox_id_and_the_nonce() {
    let id = MailboxId::new([5; 32]);
    let fields = MailboxReadProof::signed_fields(PEER, &id, &nonce(9)).expect("bytes");
    let signed = [MAILBOX_READ_DOMAIN.as_bytes(), &fields].concat();
    assert_eq!(&signed[..22], b"pigeon.mailbox-read.v1");
    assert_eq!(signed[22], 8);
    assert_eq!(&signed[23..31], PEER);
    assert_eq!(signed[31..63], [5; 32]);
    assert_eq!(signed[63..], [9; 32]);
    assert_eq!(signed.len(), 22 + 1 + PEER.len() + 64);
}

#[test]
fn a_signed_proof_verifies_under_the_mailbox_public_key() {
    let key = mailbox_key();
    let proof = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("sign");
    assert_eq!(proof.verify(&public(&key), PEER, &nonce(1)), Ok(()));
}

#[test]
fn the_proof_names_the_mailbox_of_the_signing_key() {
    let key = mailbox_key();
    let fields = MailboxReadProof::signed_fields(PEER, &public(&key).mailbox_id(), &nonce(1))
        .expect("bytes");
    let proof = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("sign");
    assert_eq!(
        public(&key).verify(
            MAILBOX_READ_DOMAIN,
            &fields,
            &MailboxSignature::from_bytes(proof.as_bytes()).expect("64")
        ),
        Ok(())
    );
}

#[test]
fn a_proof_is_refused_under_another_key_node_or_nonce() {
    let key = mailbox_key();
    let proof = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("sign");
    let refused = Err(MailboxProofError::InvalidSignature);
    assert_eq!(
        proof.verify(&public(&mailbox_key()), PEER, &nonce(1)),
        refused,
        "another mailbox key, hence another mailbox"
    );
    assert_eq!(
        proof.verify(
            &public(&key),
            &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0xaa, 0xbc],
            &nonce(1)
        ),
        refused,
        "another node"
    );
    assert_eq!(
        proof.verify(&public(&key), PEER, &nonce(2)),
        refused,
        "another nonce"
    );
}

#[test]
fn a_peer_id_that_is_a_prefix_of_another_does_not_verify_for_it() {
    let key = mailbox_key();
    let proof = MailboxReadProof::sign(&key, &PEER[..4], &nonce(1)).expect("sign");
    assert_eq!(
        proof.verify(&public(&key), PEER, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_signature_over_another_domain_by_the_same_key_is_refused() {
    let key = mailbox_key();
    let id = public(&key).mailbox_id();
    for other_domain in [
        &b"pigeon.mailbox-get.v1"[..],
        b"pigeon.mailbox-keys.v1",
        b"pigeon.intro-read.v1",
    ] {
        let mut signed = Vec::new();
        signed.extend_from_slice(other_domain);
        signed.push(u8::try_from(PEER.len()).expect("short"));
        signed.extend_from_slice(PEER);
        signed.extend_from_slice(id.as_bytes());
        signed.extend_from_slice(nonce(1).as_bytes());
        assert_eq!(
            proof_over(key.scalar(), &signed).verify(&public(&key), PEER, &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "{}",
            String::from_utf8_lossy(other_domain)
        );
    }
}

#[test]
fn a_signature_over_the_next_version_of_the_domain_is_refused() {
    let key = mailbox_key();
    let mut domain = MAILBOX_READ_DOMAIN.as_bytes().to_vec();
    *domain.last_mut().expect("not empty") = b'2';
    let mut signed = domain;
    signed.push(u8::try_from(PEER.len()).expect("short"));
    signed.extend_from_slice(PEER);
    signed.extend_from_slice(public(&key).mailbox_id().as_bytes());
    signed.extend_from_slice(nonce(1).as_bytes());
    let proof = proof_over(key.scalar(), &signed);
    assert_eq!(
        proof.verify(&public(&key), PEER, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_write_key_signature_over_the_read_bytes_is_refused() {
    let key = mailbox_key();
    let write_key = MailboxWriteKey::generate_for_tests().expect("write key");
    let fields = MailboxReadProof::signed_fields(PEER, &public(&key).mailbox_id(), &nonce(1))
        .expect("bytes");
    let signed = [MAILBOX_READ_DOMAIN.as_bytes(), &fields].concat();
    let proof = proof_over(write_key.scalar(), &signed);
    assert_eq!(
        proof.verify(&public(&key), PEER, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_flipped_bit_in_any_signature_byte_is_refused() {
    let key = mailbox_key();
    let proof = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("sign");
    for index in 0..64 {
        let mut bytes = *proof.as_bytes();
        bytes[index] ^= 0x01;
        let damaged = MailboxReadProof::from_bytes(&bytes).expect("64 bytes");
        assert_eq!(
            damaged.verify(&public(&key), PEER, &nonce(1)),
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
    let proof = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("sign");
    assert_eq!(
        MailboxReadProof::sign(&key, &[], &nonce(1)),
        Err(MailboxProofError::NodePeerId)
    );
    assert_eq!(
        proof.verify(&public(&key), &[1_u8; 256], &nonce(1)),
        Err(MailboxProofError::NodePeerId)
    );
}

#[test]
fn a_proof_reads_back_from_its_bytes() {
    let key = mailbox_key();
    let proof = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("sign");
    assert_eq!(MailboxReadProof::from_bytes(proof.as_bytes()), Ok(proof));
}
