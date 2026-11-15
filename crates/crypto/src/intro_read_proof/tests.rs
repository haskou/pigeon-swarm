// SPDX-License-Identifier: AGPL-3.0-only
//! The intro read proof with real keys and real signatures (ADR 0021 section
//! 2.7). The frozen vectors, with an independent oracle, are in
//! `tests/it/mailbox_proof_vectors.rs`.

use super::*;
use crate::account::IdentityPqKeyHash;
use crate::identity::IdentityPublicKey;
use crate::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};
use crate::keys::test_support::{libsignal_accepts, with_group_order_added};

const PEER: &[u8] = &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0xaa, 0xbb];

/// A new account id: a device key is a handy canonical classical key, and 2 592
/// drawn bytes are an ML-DSA-87 public key (spec section 3.13.7); nobody holds
/// either private key.
fn new_account() -> AccountId {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let identity =
        IdentityPublicKey::from_serialized(&key.public_key().expect("public").serialize())
            .expect("canonical");
    let mut pq_bytes = vec![0_u8; PQ_PUBLIC_KEY_LEN];
    crate::random::fill(&mut pq_bytes);
    let identity_pq = IdentityPqPublicKey::from_bytes(&pq_bytes).expect("every length-exact key");
    AccountId::of(&identity, &IdentityPqKeyHash::of(&identity_pq))
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("device id")
}

fn nonce(seed: u8) -> ChallengeNonce {
    ChallengeNonce::new([seed; 32])
}

fn public(key: &DeviceAuthKey) -> DeviceAuthPublicKey {
    key.public_key().expect("public key")
}

#[test]
fn the_signed_bytes_are_the_domain_the_peer_id_the_account_the_device_and_the_nonce() {
    let account = new_account();
    let signed = IntroReadProof::signed_bytes(PEER, &account, device(2), &nonce(9)).expect("bytes");
    assert_eq!(&signed[..20], b"pigeon.intro-read.v1");
    assert_eq!(signed[20], 8);
    assert_eq!(&signed[21..29], PEER);
    assert_eq!(signed[29..61], *account.as_bytes());
    assert_eq!(signed[61], 2);
    assert_eq!(signed[62..], [9; 32]);
    assert_eq!(signed.len(), 20 + 1 + PEER.len() + 32 + 1 + 32);
}

#[test]
fn a_signed_proof_verifies_under_the_device_public_key() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let proof = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    assert_eq!(
        proof.verify(&public(&key), PEER, &account, device(1), &nonce(1)),
        Ok(())
    );
}

#[test]
fn a_proof_is_refused_under_another_key_node_account_device_or_nonce() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let proof = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    let refused = Err(MailboxProofError::InvalidSignature);
    let other_key = DeviceAuthKey::generate_for_tests().expect("key");
    assert_eq!(
        proof.verify(&public(&other_key), PEER, &account, device(1), &nonce(1)),
        refused,
        "another device key"
    );
    assert_eq!(
        proof.verify(&public(&key), &PEER[..4], &account, device(1), &nonce(1)),
        refused,
        "another node"
    );
    assert_eq!(
        proof.verify(&public(&key), PEER, &new_account(), device(1), &nonce(1)),
        refused,
        "another account"
    );
    assert_eq!(
        proof.verify(&public(&key), PEER, &account, device(2), &nonce(1)),
        refused,
        "another device"
    );
    assert_eq!(
        proof.verify(&public(&key), PEER, &account, device(1), &nonce(2)),
        refused,
        "another nonce"
    );
}

#[test]
fn a_signature_over_another_domain_by_the_same_key_is_refused() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    for other_domain in [
        &b"pigeon.mailbox-read.v1"[..],
        b"pigeon.mailbox-get.v1",
        b"pigeon.session-binding.v1",
    ] {
        let mut signed = Vec::new();
        signed.extend_from_slice(other_domain);
        signed.push(u8::try_from(PEER.len()).expect("short"));
        signed.extend_from_slice(PEER);
        signed.extend_from_slice(account.as_bytes());
        signed.push(1);
        signed.extend_from_slice(nonce(1).as_bytes());
        let signature = key.sign(&signed).expect("sign");
        let proof = IntroReadProof::from_bytes(signature.as_bytes()).expect("64 bytes");
        assert_eq!(
            proof.verify(&public(&key), PEER, &account, device(1), &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "{}",
            String::from_utf8_lossy(other_domain)
        );
    }
}

#[test]
fn a_signature_over_the_next_version_of_the_domain_is_refused() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let mut domain = INTRO_READ_DOMAIN.to_vec();
    *domain.last_mut().expect("not empty") = b'2';
    let mut signed = domain;
    signed.push(u8::try_from(PEER.len()).expect("short"));
    signed.extend_from_slice(PEER);
    signed.extend_from_slice(account.as_bytes());
    signed.push(1);
    signed.extend_from_slice(nonce(1).as_bytes());
    let proof =
        IntroReadProof::from_bytes(key.sign(&signed).expect("sign").as_bytes()).expect("64 bytes");
    assert_eq!(
        proof.verify(&public(&key), PEER, &account, device(1), &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_signature_with_the_group_order_added_is_refused() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let proof = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    let malleated = with_group_order_added(proof.as_bytes());
    let signed = IntroReadProof::signed_bytes(PEER, &account, device(1), &nonce(1)).expect("bytes");
    assert!(
        libsignal_accepts(&public(&key).serialize(), &signed, &malleated),
        "libsignal alone accepts s + L"
    );
    let forged = IntroReadProof::from_bytes(&malleated).expect("64 bytes");
    assert_eq!(
        forged.verify(&public(&key), PEER, &account, device(1), &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_flipped_bit_in_any_signature_byte_is_refused() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let proof = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    for index in 0..64 {
        let mut bytes = *proof.as_bytes();
        bytes[index] ^= 0x01;
        let damaged = IntroReadProof::from_bytes(&bytes).expect("64 bytes");
        assert_eq!(
            damaged.verify(&public(&key), PEER, &account, device(1), &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "byte {index}"
        );
    }
}

#[test]
fn an_empty_or_over_long_peer_id_is_refused_for_signing_and_verifying() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let proof = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    for peer in [&[][..], &[1_u8; 256][..]] {
        assert_eq!(
            IntroReadProof::sign(&key, peer, &account, device(1), &nonce(1)),
            Err(MailboxProofError::NodePeerId)
        );
        assert_eq!(
            proof.verify(&public(&key), peer, &account, device(1), &nonce(1)),
            Err(MailboxProofError::NodePeerId)
        );
    }
}

#[test]
fn a_signature_that_is_not_64_bytes_is_refused_at_parse() {
    for length in [0, 63, 65] {
        assert_eq!(
            IntroReadProof::from_bytes(&vec![1; length]),
            Err(MailboxProofError::InvalidSignature)
        );
    }
}

#[test]
fn a_proof_reads_back_from_its_bytes() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let proof =
        IntroReadProof::sign(&key, PEER, &new_account(), device(1), &nonce(1)).expect("sign");
    assert_eq!(IntroReadProof::from_bytes(proof.as_bytes()), Ok(proof));
}

#[test]
fn raw_account_bytes_verify_the_same_proof_as_the_typed_account() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let proof = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    assert_eq!(
        proof.verify_for_account_bytes(
            &public(&key),
            PEER,
            account.as_bytes(),
            device(1),
            &nonce(1)
        ),
        Ok(())
    );
}

#[test]
fn a_raw_account_that_is_not_exactly_32_bytes_is_refused_even_with_a_valid_signature() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let proof = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    let mut longer = account.as_bytes().to_vec();
    longer.push(0);
    let mut prefixed = vec![0];
    prefixed.extend_from_slice(account.as_bytes());
    for (name, raw) in [
        ("empty", Vec::new()),
        ("31 bytes", account.as_bytes()[..31].to_vec()),
        ("33 bytes, trailing zero", longer),
        ("33 bytes, leading zero", prefixed),
        ("64 bytes", [account.as_bytes().as_slice(); 2].concat()),
    ] {
        assert_eq!(
            proof.verify_for_account_bytes(&public(&key), PEER, &raw, device(1), &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "{name}"
        );
    }
}

#[test]
fn a_signature_over_a_non_canonical_account_encoding_is_refused() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let mut trailing = account.as_bytes().to_vec();
    trailing.push(0);
    let mut leading = vec![0];
    leading.extend_from_slice(account.as_bytes());
    // The signer builds each message by hand with a differently sized account
    // field: the forgeries that a missing or one-sided length check lets through.
    for (name, raw) in [
        ("empty", Vec::new()),
        ("31 bytes", account.as_bytes()[..31].to_vec()),
        ("33 bytes, trailing zero", trailing),
        ("33 bytes, leading zero", leading),
    ] {
        let mut signed = INTRO_READ_DOMAIN.to_vec();
        signed.push(u8::try_from(PEER.len()).expect("short"));
        signed.extend_from_slice(PEER);
        signed.extend_from_slice(&raw);
        signed.push(1);
        signed.extend_from_slice(nonce(1).as_bytes());
        let proof = IntroReadProof::from_bytes(key.sign(&signed).expect("sign").as_bytes())
            .expect("64 bytes");
        assert_eq!(
            proof.verify_for_account_bytes(&public(&key), PEER, &raw, device(1), &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "{name}"
        );
    }
}

#[test]
fn raw_account_bytes_refuse_another_key_node_account_device_or_nonce() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let other_account = new_account();
    let proof = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    let refused = Err(MailboxProofError::InvalidSignature);
    let raw = account.as_bytes();
    let other_key = DeviceAuthKey::generate_for_tests().expect("key");
    assert_eq!(
        proof.verify_for_account_bytes(&public(&other_key), PEER, raw, device(1), &nonce(1)),
        refused,
        "another device key"
    );
    assert_eq!(
        proof.verify_for_account_bytes(&public(&key), &PEER[..4], raw, device(1), &nonce(1)),
        refused,
        "another node"
    );
    assert_eq!(
        proof.verify_for_account_bytes(
            &public(&key),
            PEER,
            other_account.as_bytes(),
            device(1),
            &nonce(1)
        ),
        refused,
        "another account"
    );
    assert_eq!(
        proof.verify_for_account_bytes(&public(&key), PEER, raw, device(2), &nonce(1)),
        refused,
        "another device"
    );
    assert_eq!(
        proof.verify_for_account_bytes(&public(&key), PEER, raw, device(1), &nonce(2)),
        refused,
        "another nonce"
    );
}

#[test]
fn raw_account_bytes_refuse_an_empty_or_over_long_peer_id() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let proof = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    for peer in [&[][..], &[1_u8; 256][..]] {
        assert_eq!(
            proof.verify_for_account_bytes(
                &public(&key),
                peer,
                account.as_bytes(),
                device(1),
                &nonce(1)
            ),
            Err(MailboxProofError::NodePeerId)
        );
    }
}

#[test]
fn raw_account_bytes_of_the_wrong_length_win_over_a_bad_peer_id() {
    let key = DeviceAuthKey::generate_for_tests().expect("key");
    let account = new_account();
    let proof = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    assert_eq!(
        proof.verify_for_account_bytes(&public(&key), &[], &[7_u8; 31], device(1), &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}
