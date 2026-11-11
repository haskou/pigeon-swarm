// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox confirm proof with real keys and real signatures (ADR 0021
//! sections 2.8 and 2.11). The layout of the signed bytes is pinned by its
//! known answer in `pigeon-proto` (`confirm_statement` tests).

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_v1::{MAILBOX_KEYS_DOMAIN, MAILBOX_READ_DOMAIN};

use super::*;
use crate::keys::test_support::{libsignal_accepts, with_group_order_added};
use crate::mailbox_read_proof::MailboxReadProof;
use crate::mailbox_registration::MailboxRegistration;
use crate::mailbox_write_key::MailboxWriteKey;
use crate::mailbox_write_proof::MailboxWriteProof;

const TIME: u64 = 1_800_000_000_123;
const PEER: &[u8] = &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0xaa, 0xbb];

fn mailbox_key() -> MailboxKey {
    MailboxKey::generate_for_tests().expect("mailbox key")
}

fn public(key: &MailboxKey) -> MailboxPublicKey {
    key.public_key().expect("public key")
}

/// `count` strictly ascending digests.
fn digests(count: usize) -> MailboxBlobDigests {
    MailboxBlobDigests::new(
        (1..=count)
            .map(|index| {
                let mut digest = [0x30_u8; 32];
                digest[0] = u8::try_from(index).expect("at most 255 digests");
                MailboxBlobDigest::new(digest)
            })
            .collect(),
    )
    .expect("ascending digests")
}

/// The confirm statement of `key` with its first `domain_len` bytes replaced
/// by `domain`: the same fields under another domain.
fn fields_under(domain: &[u8], key: &MailboxKey, list: &MailboxBlobDigests) -> Vec<u8> {
    let signed = MailboxConfirmProof::signed_bytes(&public(key).mailbox_id(), TIME, list);
    let mut message = domain.to_vec();
    message.extend_from_slice(&signed[MAILBOX_CONFIRM_DOMAIN.len()..]);
    message
}

#[test]
fn a_mailbox_confirm_verifies_under_its_mailbox_key() {
    let key = mailbox_key();
    for count in [1, 64] {
        let list = digests(count);
        let proof = MailboxConfirmProof::sign(&key, TIME, &list).expect("sign");
        assert_eq!(proof.verify(&public(&key), TIME, &list), Ok(()), "{count}");
    }
}

#[test]
fn a_mailbox_confirm_fails_under_another_mailbox_key() {
    let list = digests(2);
    let proof = MailboxConfirmProof::sign(&mailbox_key(), TIME, &list).expect("sign");
    assert_eq!(
        proof.verify(&public(&mailbox_key()), TIME, &list),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_mailbox_confirm_fails_for_another_ts_or_digests() {
    let key = mailbox_key();
    let proof = MailboxConfirmProof::sign(&key, TIME, &digests(2)).expect("sign");
    let refused = Err(MailboxProofError::InvalidSignature);
    assert_eq!(proof.verify(&public(&key), TIME + 1, &digests(2)), refused);
    assert_eq!(proof.verify(&public(&key), TIME, &digests(1)), refused);
    assert_eq!(proof.verify(&public(&key), TIME, &digests(3)), refused);
}

#[test]
fn the_signed_mailbox_id_is_derived_from_the_key() {
    let key = mailbox_key();
    let list = digests(1);
    let proof = MailboxConfirmProof::sign(&key, TIME, &list).expect("sign");
    let signed = mailbox_confirm_signed_bytes(&public(&key).mailbox_id(), TIME, &list);
    assert_eq!(&signed[25..57], public(&key).mailbox_id().as_bytes());
    assert_eq!(
        public(&key).verify(
            &signed,
            &MailboxSignature::from_bytes(proof.as_bytes()).expect("64")
        ),
        Ok(())
    );
    let other = mailbox_confirm_signed_bytes(&MailboxId::new([0x4d; 32]), TIME, &list);
    assert!(
        public(&key)
            .verify(
                &other,
                &MailboxSignature::from_bytes(proof.as_bytes()).expect("64")
            )
            .is_err()
    );
}

#[test]
fn a_scalar_at_or_above_l_is_refused() {
    let key = mailbox_key();
    let list = digests(2);
    let proof = MailboxConfirmProof::sign(&key, TIME, &list).expect("sign");
    let malleated = with_group_order_added(proof.as_bytes());
    let signed = MailboxConfirmProof::signed_bytes(&public(&key).mailbox_id(), TIME, &list);
    assert!(
        libsignal_accepts(&public(&key).serialize(), &signed, &malleated),
        "libsignal alone accepts s + L"
    );
    let forged = MailboxConfirmProof::from_bytes(&malleated).expect("64 bytes");
    assert_eq!(
        forged.verify(&public(&key), TIME, &list),
        Err(MailboxProofError::InvalidSignature)
    );
}

/// The blob of `put-small-sign-bit-0` in the frozen vectors of ADR 0021
/// (`docs/adr/vectors/0021-mailbox-proofs-v1.json`) and its `blob_digest`.
const VECTOR_BLOB: &[u8] = b"vector blob: a sealed message";
const VECTOR_BLOB_DIGEST: [u8; 32] = [
    0xc7, 0x9e, 0xe2, 0x4d, 0x0f, 0x64, 0x2b, 0x54, 0x39, 0x24, 0xf3, 0xa1, 0xf7, 0x7f, 0xb6, 0xef,
    0x61, 0xb4, 0x60, 0x6e, 0x69, 0x92, 0x29, 0x15, 0x85, 0x2c, 0x2a, 0x28, 0x6a, 0x81, 0x78, 0xca,
];

#[test]
fn a_confirm_names_the_digest_the_write_proof_signs() {
    let digest = BlobDigest::of(VECTOR_BLOB);
    assert_eq!(*digest.as_bytes(), VECTOR_BLOB_DIGEST);
    let confirmed = confirm_digest(&digest);
    assert_eq!(confirmed.as_bytes(), digest.as_bytes());
    let mailbox_id = MailboxId::new([0x61; 32]);
    let write_signed = MailboxWriteProof::signed_bytes(&mailbox_id, TIME, &digest);
    assert_eq!(
        &write_signed[write_signed.len() - 32..],
        confirmed.as_bytes()
    );
    let list = MailboxBlobDigests::new(vec![confirmed]).expect("one digest");
    let confirm_signed = MailboxConfirmProof::signed_bytes(&mailbox_id, TIME, &list);
    assert_eq!(&confirm_signed[66..98], &VECTOR_BLOB_DIGEST);
}

#[test]
fn any_flipped_byte_of_the_mailbox_confirm_statement_fails() {
    let key = mailbox_key();
    let list = digests(2);
    let proof = MailboxConfirmProof::sign(&key, TIME, &list).expect("sign");
    let signature = MailboxSignature::from_bytes(proof.as_bytes()).expect("64");
    let signed = MailboxConfirmProof::signed_bytes(&public(&key).mailbox_id(), TIME, &list);
    assert_eq!(public(&key).verify(&signed, &signature), Ok(()));
    for index in 0..signed.len() {
        let mut changed = signed.clone();
        changed[index] ^= 0x01;
        assert!(
            public(&key).verify(&changed, &signature).is_err(),
            "byte {index}"
        );
    }
}

#[test]
fn a_truncated_or_extended_mailbox_statement_fails() {
    let key = mailbox_key();
    let list = digests(2);
    let proof = MailboxConfirmProof::sign(&key, TIME, &list).expect("sign");
    let signature = MailboxSignature::from_bytes(proof.as_bytes()).expect("64");
    let signed = MailboxConfirmProof::signed_bytes(&public(&key).mailbox_id(), TIME, &list);
    let mut extended = signed.clone();
    extended.push(0);
    for changed in [&signed[..signed.len() - 1], &extended[..]] {
        assert!(public(&key).verify(changed, &signature).is_err());
    }
}

#[test]
fn a_signature_that_is_not_64_bytes_is_refused_at_parse() {
    for length in [0, 63, 65] {
        assert_eq!(
            MailboxConfirmProof::from_bytes(&vec![1; length]),
            Err(MailboxProofError::InvalidSignature)
        );
    }
}

/// ADR 0021 §2.10: one key, three domains. A signature by `MK` under one
/// domain never verifies under another, both ways, even over the same field
/// bytes; a write key's signature over the confirm bytes is refused too.
#[test]
fn a_mailbox_confirm_is_not_a_read_proof_or_a_registration_and_back() {
    let key = mailbox_key();
    let list = digests(2);
    let refused = Err(MailboxProofError::InvalidSignature);
    let nonce = ChallengeNonce::new([3; 32]);
    let confirm = MailboxConfirmProof::sign(&key, TIME, &list).expect("sign");

    // A confirm is neither a read proof nor a registration.
    let as_read = MailboxReadProof::from_bytes(confirm.as_bytes()).expect("64 bytes");
    assert_eq!(as_read.verify(&public(&key), PEER, &nonce), refused);
    let write_public = MailboxWriteKey::generate_for_tests()
        .expect("write key")
        .public_key()
        .expect("public");
    let registration = MailboxRegistration::sign(&key, 1, &write_public).expect("record");
    let confirm_signature = MailboxSignature::from_bytes(confirm.as_bytes()).expect("64");
    assert!(
        public(&key)
            .verify(&registration.signed_bytes(), &confirm_signature)
            .is_err()
    );

    // Neither a read proof nor a registration is a confirm.
    let read = MailboxReadProof::sign(&key, PEER, &nonce).expect("sign");
    let read_as_confirm = MailboxConfirmProof::from_bytes(read.as_bytes()).expect("64 bytes");
    assert_eq!(read_as_confirm.verify(&public(&key), TIME, &list), refused);
    let registration_as_confirm =
        MailboxConfirmProof::from_bytes(registration.signature().as_bytes()).expect("64 bytes");
    assert_eq!(
        registration_as_confirm.verify(&public(&key), TIME, &list),
        refused
    );

    // The confirm fields signed under the other two domains of the same key.
    for other_domain in [MAILBOX_READ_DOMAIN, MAILBOX_KEYS_DOMAIN] {
        let signature = key
            .sign(&fields_under(other_domain, &key, &list))
            .expect("sign");
        let proof = MailboxConfirmProof::from_bytes(signature.as_bytes()).expect("64 bytes");
        assert_eq!(proof.verify(&public(&key), TIME, &list), refused);
    }

    // The write key's signature over the confirm bytes.
    let write_key = MailboxWriteKey::generate_for_tests().expect("write key");
    let signed = MailboxConfirmProof::signed_bytes(&public(&key).mailbox_id(), TIME, &list);
    let by_write_key = write_key.sign(&signed).expect("sign");
    let proof = MailboxConfirmProof::from_bytes(by_write_key.as_bytes()).expect("64 bytes");
    assert_eq!(proof.verify(&public(&key), TIME, &list), refused);
}

#[test]
fn a_proof_reads_back_from_its_bytes() {
    let key = mailbox_key();
    let proof = MailboxConfirmProof::sign(&key, TIME, &digests(1)).expect("sign");
    assert_eq!(MailboxConfirmProof::from_bytes(proof.as_bytes()), Ok(proof));
}
