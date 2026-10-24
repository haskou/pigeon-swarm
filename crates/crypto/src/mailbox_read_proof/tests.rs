// SPDX-License-Identifier: AGPL-3.0-only
//! The read proof with real keys and real signatures (ADR 0021 section 2.4).
//! The frozen vectors, with an independent oracle, are in
//! `tests/mailbox_proof_vectors.rs`.

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::curve_key::{self, tests::with_group_order_added};
use crate::mailbox_write_key::MailboxWriteKey;

const PEER: &[u8] = &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0xaa, 0xbb];

fn mailbox_key() -> MailboxKey {
    MailboxKey::generate(None, &clock_at_millis(1)).expect("mailbox key")
}

fn public(key: &MailboxKey) -> MailboxPublicKey {
    key.public_key().expect("public key")
}

fn nonce(seed: u8) -> ChallengeNonce {
    ChallengeNonce::new([seed; 32])
}

#[test]
fn the_signed_bytes_are_the_domain_the_peer_id_the_mailbox_id_and_the_nonce() {
    let id = MailboxId::new([5; 32]);
    let signed = MailboxReadProof::signed_bytes(PEER, &id, &nonce(9)).expect("bytes");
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
    let signed =
        MailboxReadProof::signed_bytes(PEER, &public(&key).mailbox_id(), &nonce(1)).expect("bytes");
    let proof = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("sign");
    assert_eq!(
        public(&key).verify(
            &signed,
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
        let signature = key.sign(&signed).expect("sign");
        let proof = MailboxReadProof::from_bytes(signature.as_bytes()).expect("64 bytes");
        assert_eq!(
            proof.verify(&public(&key), PEER, &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "{}",
            String::from_utf8_lossy(other_domain)
        );
    }
}

#[test]
fn a_signature_over_the_next_version_of_the_domain_is_refused() {
    let key = mailbox_key();
    let mut domain = MAILBOX_READ_DOMAIN.to_vec();
    *domain.last_mut().expect("not empty") = b'2';
    let mut signed = domain;
    signed.push(u8::try_from(PEER.len()).expect("short"));
    signed.extend_from_slice(PEER);
    signed.extend_from_slice(public(&key).mailbox_id().as_bytes());
    signed.extend_from_slice(nonce(1).as_bytes());
    let proof = MailboxReadProof::from_bytes(key.sign(&signed).expect("sign").as_bytes())
        .expect("64 bytes");
    assert_eq!(
        proof.verify(&public(&key), PEER, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_write_key_signature_over_the_read_bytes_is_refused() {
    let key = mailbox_key();
    let write_key = MailboxWriteKey::generate(None, &clock_at_millis(1)).expect("write key");
    let signed =
        MailboxReadProof::signed_bytes(PEER, &public(&key).mailbox_id(), &nonce(1)).expect("bytes");
    let signature = write_key.sign(&signed).expect("sign");
    let proof = MailboxReadProof::from_bytes(signature.as_bytes()).expect("64 bytes");
    assert_eq!(
        proof.verify(&public(&key), PEER, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_signature_with_the_group_order_added_is_refused() {
    let key = mailbox_key();
    let proof = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("sign");
    let malleated = with_group_order_added(proof.as_bytes());
    let signed =
        MailboxReadProof::signed_bytes(PEER, &public(&key).mailbox_id(), &nonce(1)).expect("bytes");
    let libsignal_key = curve_key::to_libsignal(&public(&key).serialize()).expect("key");
    assert!(
        libsignal_key.verify_signature(&signed, &malleated),
        "libsignal alone accepts s + L"
    );
    let forged = MailboxReadProof::from_bytes(&malleated).expect("64 bytes");
    assert_eq!(
        forged.verify(&public(&key), PEER, &nonce(1)),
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

#[test]
fn an_empty_or_over_long_peer_id_is_refused_for_signing_and_verifying() {
    let key = mailbox_key();
    let proof = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("sign");
    for peer in [&[][..], &[1_u8; 256][..]] {
        assert_eq!(
            MailboxReadProof::sign(&key, peer, &nonce(1)),
            Err(MailboxProofError::NodePeerId)
        );
        assert_eq!(
            proof.verify(&public(&key), peer, &nonce(1)),
            Err(MailboxProofError::NodePeerId)
        );
    }
    let longest = [1_u8; 255];
    let long_proof = MailboxReadProof::sign(&key, &longest, &nonce(1)).expect("sign");
    assert_eq!(
        long_proof.verify(&public(&key), &longest, &nonce(1)),
        Ok(())
    );
}

#[test]
fn a_signature_that_is_not_64_bytes_is_refused_at_parse() {
    for length in [0, 63, 65] {
        assert_eq!(
            MailboxReadProof::from_bytes(&vec![1; length]),
            Err(MailboxProofError::InvalidSignature)
        );
    }
}

#[test]
fn a_proof_reads_back_from_its_bytes() {
    let key = mailbox_key();
    let proof = MailboxReadProof::sign(&key, PEER, &nonce(1)).expect("sign");
    assert_eq!(MailboxReadProof::from_bytes(proof.as_bytes()), Ok(proof));
}
