// SPDX-License-Identifier: AGPL-3.0-only
//! The write proof with real keys and real signatures (ADR 0021 section 2.5).
//! The frozen vectors, with an independent oracle, are in
//! `tests/it/mailbox_proof_vectors.rs`.

use super::*;
use crate::keys::test_support::{libsignal_accepts, with_group_order_added};
use crate::mailbox_write_key::MailboxWriteKey;
use crate::received_write_key::ReceivedWriteKey;

const TIMESTAMP: u64 = 1_792_800_000_000;

fn write_key() -> MailboxWriteKey {
    MailboxWriteKey::generate_for_tests().expect("write key")
}

fn mailbox_id(seed: u8) -> MailboxId {
    MailboxId::new([seed; 32])
}

fn public(key: &MailboxWriteKey) -> MailboxWritePublicKey {
    key.public_key().expect("public key")
}

#[test]
fn the_signed_bytes_are_the_domain_the_id_the_timestamp_and_the_digest() {
    let digest = BlobDigest::of(b"blob");
    let signed = MailboxWriteProof::signed_bytes(&mailbox_id(7), 0x0102_0304_0506_0708, &digest);
    assert_eq!(signed.len(), 93);
    assert_eq!(&signed[..21], b"pigeon.mailbox-put.v1");
    assert_eq!(signed[21..53], [7; 32]);
    assert_eq!(signed[53..61], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(signed[61..], *digest.as_bytes());
}

#[test]
fn a_signed_proof_verifies_under_the_write_public_key() {
    let key = write_key();
    let proof =
        MailboxWriteProof::sign(&key, &mailbox_id(1), TIMESTAMP, b"the blob").expect("sign");
    assert_eq!(
        proof.verify(&public(&key), &mailbox_id(1), &BlobDigest::of(b"the blob")),
        Ok(())
    );
    assert_eq!(proof.timestamp_ms(), TIMESTAMP);
}

#[test]
fn the_extreme_timestamps_sign_and_verify() {
    let key = write_key();
    for timestamp in [0, u64::MAX] {
        let proof = MailboxWriteProof::sign(&key, &mailbox_id(1), timestamp, b"x").expect("sign");
        assert_eq!(
            proof.verify(&public(&key), &mailbox_id(1), &BlobDigest::of(b"x")),
            Ok(())
        );
    }
}

#[test]
fn two_proofs_for_the_same_fields_differ_and_both_verify() {
    let key = write_key();
    let first = MailboxWriteProof::sign(&key, &mailbox_id(1), TIMESTAMP, b"b").expect("sign");
    let second = MailboxWriteProof::sign(&key, &mailbox_id(1), TIMESTAMP, b"b").expect("sign");
    assert_ne!(first.signature(), second.signature());
    for proof in [first, second] {
        assert_eq!(
            proof.verify(&public(&key), &mailbox_id(1), &BlobDigest::of(b"b")),
            Ok(())
        );
    }
}

#[test]
fn a_proof_is_refused_under_another_key_mailbox_blob_or_timestamp() {
    let key = write_key();
    let proof = MailboxWriteProof::sign(&key, &mailbox_id(1), TIMESTAMP, b"blob").expect("sign");
    let digest = BlobDigest::of(b"blob");
    let other_timestamp =
        MailboxWriteProof::from_parts(TIMESTAMP + 1, proof.signature().as_bytes())
            .expect("well-formed");
    let refused = Err(MailboxProofError::InvalidSignature);
    assert_eq!(
        proof.verify(&public(&write_key()), &mailbox_id(1), &digest),
        refused,
        "another key"
    );
    assert_eq!(
        proof.verify(&public(&key), &mailbox_id(2), &digest),
        refused,
        "another mailbox"
    );
    assert_eq!(
        proof.verify(&public(&key), &mailbox_id(1), &BlobDigest::of(b"blob2")),
        refused,
        "another blob"
    );
    assert_eq!(
        other_timestamp.verify(&public(&key), &mailbox_id(1), &digest),
        refused,
        "another timestamp"
    );
}

#[test]
fn a_signature_over_another_domain_is_refused() {
    let key = write_key();
    let digest = BlobDigest::of(b"blob");
    let mut signed = MailboxWriteProof::signed_bytes(&mailbox_id(1), TIMESTAMP, &digest);
    signed[..21].copy_from_slice(b"pigeon.mailbox-get.v1");
    let signature = key.sign(&signed).expect("sign");
    let proof =
        MailboxWriteProof::from_parts(TIMESTAMP, signature.as_bytes()).expect("well-formed");
    assert_eq!(
        proof.verify(&public(&key), &mailbox_id(1), &digest),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_mailbox_key_signature_over_the_same_bytes_is_refused() {
    let write = write_key();
    let mailbox_key = crate::mailbox_key::MailboxKey::generate_for_tests().expect("mailbox key");
    let digest = BlobDigest::of(b"blob");
    let signed = MailboxWriteProof::signed_bytes(&mailbox_id(1), TIMESTAMP, &digest);
    let signature = mailbox_key.sign(&signed).expect("sign");
    let proof =
        MailboxWriteProof::from_parts(TIMESTAMP, signature.as_bytes()).expect("well-formed");
    assert_eq!(
        proof.verify(&public(&write), &mailbox_id(1), &digest),
        Err(MailboxProofError::InvalidSignature)
    );
}

/// The rule of the handbook for every `XEdDSA` verifier: `s + L` verifies in
/// libsignal alone, so the proof would have two encodings.
#[test]
fn a_signature_with_the_group_order_added_is_refused() {
    let key = write_key();
    let digest = BlobDigest::of(b"blob");
    let proof = MailboxWriteProof::sign(&key, &mailbox_id(1), TIMESTAMP, b"blob").expect("sign");
    let malleated = with_group_order_added(proof.signature().as_bytes());
    let signed = MailboxWriteProof::signed_bytes(&mailbox_id(1), TIMESTAMP, &digest);
    assert!(
        libsignal_accepts(&public(&key).serialize(), &signed, &malleated),
        "libsignal alone accepts s + L"
    );
    let forged = MailboxWriteProof::from_parts(TIMESTAMP, &malleated).expect("64 bytes");
    assert_eq!(
        forged.verify(&public(&key), &mailbox_id(1), &digest),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_flipped_bit_in_any_signature_byte_is_refused() {
    let key = write_key();
    let digest = BlobDigest::of(b"blob");
    let proof = MailboxWriteProof::sign(&key, &mailbox_id(1), TIMESTAMP, b"blob").expect("sign");
    for index in 0..64 {
        let mut bytes = *proof.signature().as_bytes();
        bytes[index] ^= 0x01;
        let damaged = MailboxWriteProof::from_parts(TIMESTAMP, &bytes).expect("64 bytes");
        assert_eq!(
            damaged.verify(&public(&key), &mailbox_id(1), &digest),
            Err(MailboxProofError::InvalidSignature),
            "byte {index}"
        );
    }
}

#[test]
fn a_signature_that_is_not_64_bytes_is_refused_at_parse() {
    for length in [0, 63, 65, 72] {
        assert_eq!(
            MailboxWriteProof::from_parts(TIMESTAMP, &vec![1; length]),
            Err(MailboxProofError::InvalidSignature),
            "{length} bytes"
        );
    }
}

#[test]
fn the_stored_form_is_the_timestamp_then_the_signature_and_reads_back() {
    let key = write_key();
    let proof = MailboxWriteProof::sign(&key, &mailbox_id(1), TIMESTAMP, b"blob").expect("sign");
    let stored = proof.to_stored_bytes();
    assert_eq!(stored.len(), 72);
    assert_eq!(stored[..8], TIMESTAMP.to_be_bytes());
    assert_eq!(stored[8..], *proof.signature().as_bytes());
    assert_eq!(MailboxWriteProof::from_stored_bytes(&stored), Ok(proof));
}

#[test]
fn a_stored_proof_of_another_length_is_refused() {
    for length in [0, 8, 71, 73, 80] {
        assert_eq!(
            MailboxWriteProof::from_stored_bytes(&vec![0; length]),
            Err(MailboxProofError::StoredProofLength),
            "{length} bytes"
        );
    }
}

#[test]
fn the_digest_is_sha256_of_the_blob() {
    let expected = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(BlobDigest::of(b"abc").as_bytes(), &expected);
    assert_ne!(BlobDigest::of(b"abd"), BlobDigest::of(b"abc"));
}

#[test]
fn a_digest_reads_back_only_from_exactly_32_bytes() {
    let digest = BlobDigest::of(b"abc");
    assert_eq!(BlobDigest::from_bytes(digest.as_bytes()), Ok(digest));
    for length in [0, 31, 33] {
        assert_eq!(
            BlobDigest::from_bytes(&vec![0; length]),
            Err(MailboxProofError::DigestLength)
        );
    }
}

#[test]
fn the_digest_debug_shows_four_bytes_only() {
    let text = format!("{:?}", BlobDigest::of(b"abc"));
    assert_eq!(text, "BlobDigest(ba7816bf..)");
}

/// Card PS-864: the signer is a sealed trait of the two key types, reachable as
/// a generic and as `dyn`, and the proof is the same construction for both.
#[test]
fn an_own_and_a_received_key_both_sign_through_the_signer_trait() {
    let own = write_key();
    let received = ReceivedWriteKey::from_grant_bytes(&[0x42; 32]);
    let digest = BlobDigest::of(b"blob");
    for signer in [&own as &dyn PutSigner, &received as &dyn PutSigner] {
        let proof =
            MailboxWriteProof::sign(signer, &mailbox_id(7), TIMESTAMP, b"blob").expect("sign");
        let public = signer.write_public_key().expect("public");
        assert_eq!(proof.verify(&public, &mailbox_id(7), &digest), Ok(()));
    }
}

/// SL-ACCEPT864 A2: the message of the signer method is what `sign` builds, with
/// the write domain in front; the one constructor is private to this file.
#[test]
fn the_message_of_the_signer_holds_the_write_domain_in_front() {
    let signed = MailboxWriteProof::signed_bytes(&mailbox_id(7), TIMESTAMP, &BlobDigest::of(b"x"));
    let message = sealed::SignedPutMessage::new(signed);
    assert_eq!(&message.as_bytes()[..21], b"pigeon.mailbox-put.v1");
    let key = ReceivedWriteKey::from_grant_bytes(&[0x42; 32]);
    let signature = key.sign_put(&message).expect("sign");
    let proof = MailboxWriteProof::from_parts(TIMESTAMP, signature.as_bytes()).expect("parts");
    assert_eq!(
        proof.verify(
            &key.public_key().expect("public"),
            &mailbox_id(7),
            &BlobDigest::of(b"x")
        ),
        Ok(())
    );
}
