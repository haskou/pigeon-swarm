// SPDX-License-Identifier: AGPL-3.0-only
//! The intro confirm proof with real keys and real signatures (ADR 0021
//! section 2.7). The layout of the signed bytes is pinned by its known answer
//! in `pigeon-proto` (`confirm_statement` tests).

use pigeon_proto::mailbox_v1::{
    IntroBlobName, IntroQueueKey, LINKING_CLOSE_DOMAIN, linking_confirm_signed_bytes,
};

use super::*;
use crate::account::IdentityPqKeyHash;
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};
use crate::intro_read_proof::IntroReadProof;
use crate::keys::test_support::{libsignal_accepts, with_group_order_added};
use crate::mailbox_proof::node_bound_message;

const PEER: &[u8] = &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0xaa, 0xbb];

fn device_key() -> DeviceAuthKey {
    DeviceAuthKey::generate_for_tests().expect("device key")
}

fn public(key: &DeviceAuthKey) -> DeviceAuthPublicKey {
    key.public_key().expect("public key")
}

/// A new account id: a device key is a handy canonical classical key, and 2 592
/// drawn bytes are an ML-DSA-87 public key (spec section 3.13.7); nobody holds
/// either private key.
fn new_account() -> AccountId {
    let identity =
        IdentityPublicKey::from_serialized(&public(&device_key()).serialize()).expect("canonical");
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

/// `count` strictly ascending names.
fn names(count: usize) -> IntroBlobNames {
    IntroBlobNames::new(
        (1..=count)
            .map(|index| {
                let mut name = [0xC0_u8; 32];
                name[0] = u8::try_from(index).expect("at most 255 names");
                IntroBlobName::new(name)
            })
            .collect(),
    )
    .expect("ascending names")
}

fn queue_of(account: &AccountId, device_id: u8) -> IntroQueueKey {
    intro_queue_key(account.as_bytes(), device_id)
}

fn signature_of(proof: &IntroConfirmProof) -> DeviceAuthSignature {
    DeviceAuthSignature::from_bytes(proof.as_bytes()).expect("64 bytes")
}

#[test]
fn an_intro_confirm_verifies_under_the_device_key() {
    let key = device_key();
    let account = new_account();
    for count in [1, 64] {
        let list = names(count);
        let proof = IntroConfirmProof::sign(&key, PEER, &account, device(1), &nonce(1), &list)
            .expect("sign");
        assert_eq!(
            proof.verify(&public(&key), PEER, &account, device(1), &nonce(1), &list),
            Ok(()),
            "{count}"
        );
    }
}

#[test]
fn an_intro_confirm_fails_under_another_device_key() {
    let account = new_account();
    let list = names(2);
    let proof = IntroConfirmProof::sign(&device_key(), PEER, &account, device(1), &nonce(1), &list)
        .expect("sign");
    assert_eq!(
        proof.verify(
            &public(&device_key()),
            PEER,
            &account,
            device(1),
            &nonce(1),
            &list
        ),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn an_intro_confirm_fails_under_the_identity_key() {
    let identity = IdentityPrivateKey::derive_from_seed(&[0x5e; 64]).expect("identity key");
    let identity_public = identity.public_key().expect("public");
    let account = new_account();
    let key = device_key();
    let list = names(2);
    let refused = Err(MailboxProofError::InvalidSignature);
    // The device key's confirm does not verify under the identity key.
    let proof =
        IntroConfirmProof::sign(&key, PEER, &account, device(1), &nonce(1), &list).expect("sign");
    let identity_as_device =
        DeviceAuthPublicKey::from_serialized(&identity_public.serialize()).expect("canonical");
    assert_eq!(
        proof.verify(
            &identity_as_device,
            PEER,
            &account,
            device(1),
            &nonce(1),
            &list
        ),
        refused
    );
    // The identity key's signature over the confirm bytes is no device proof.
    let signed = IntroConfirmProof::signed_bytes(PEER, &account, device(1), &nonce(1), &list)
        .expect("bytes");
    let by_identity = identity.curve_key().sign(&signed).expect("sign");
    let forged = IntroConfirmProof::from_bytes(&by_identity).expect("64 bytes");
    assert_eq!(
        forged.verify(&public(&key), PEER, &account, device(1), &nonce(1), &list),
        refused
    );
}

/// The queue in the signed bytes is the one of (account, device) given, not of
/// device 1: device 2 signs, and the raw bytes rebuilt in `pigeon-proto` over
/// the queue of device 2 verify the signature.
#[test]
fn the_signed_queue_is_the_intro_queue_of_the_account_and_device() {
    let key = device_key();
    let account = new_account();
    let list = names(2);
    let proof =
        IntroConfirmProof::sign(&key, PEER, &account, device(2), &nonce(1), &list).expect("sign");
    let expected =
        intro_confirm_signed_bytes(PEER, &queue_of(&account, 2), &nonce(1), &list).expect("bytes");
    assert_ne!(queue_of(&account, 2), queue_of(&account, 1));
    assert_eq!(
        public(&key).verify(&expected, &signature_of(&proof)),
        Ok(())
    );
    let of_device_1 =
        intro_confirm_signed_bytes(PEER, &queue_of(&account, 1), &nonce(1), &list).expect("bytes");
    assert!(
        public(&key)
            .verify(&of_device_1, &signature_of(&proof))
            .is_err()
    );
}

#[test]
fn an_intro_confirm_fails_for_another_node_nonce_or_names() {
    let key = device_key();
    let account = new_account();
    let list = names(2);
    let proof =
        IntroConfirmProof::sign(&key, PEER, &account, device(1), &nonce(1), &list).expect("sign");
    let refused = Err(MailboxProofError::InvalidSignature);
    assert_eq!(
        proof.verify(
            &public(&key),
            &PEER[..4],
            &account,
            device(1),
            &nonce(1),
            &list
        ),
        refused,
        "another node"
    );
    assert_eq!(
        proof.verify(&public(&key), PEER, &account, device(1), &nonce(2), &list),
        refused,
        "another nonce"
    );
    assert_eq!(
        proof.verify(
            &public(&key),
            PEER,
            &account,
            device(1),
            &nonce(1),
            &names(3)
        ),
        refused,
        "other names"
    );
    assert_eq!(
        proof.verify(
            &public(&key),
            PEER,
            &new_account(),
            device(1),
            &nonce(1),
            &list
        ),
        refused,
        "another account"
    );
    assert_eq!(
        proof.verify(&public(&key), PEER, &account, device(2), &nonce(1), &list),
        refused,
        "another device"
    );
}

#[test]
fn a_scalar_at_or_above_l_is_refused() {
    let key = device_key();
    let account = new_account();
    let list = names(1);
    let proof =
        IntroConfirmProof::sign(&key, PEER, &account, device(1), &nonce(1), &list).expect("sign");
    let malleated = with_group_order_added(proof.as_bytes());
    let signed = IntroConfirmProof::signed_bytes(PEER, &account, device(1), &nonce(1), &list)
        .expect("bytes");
    assert!(
        libsignal_accepts(&public(&key).serialize(), &signed, &malleated),
        "libsignal alone accepts s + L"
    );
    let forged = IntroConfirmProof::from_bytes(&malleated).expect("64 bytes");
    assert_eq!(
        forged.verify(&public(&key), PEER, &account, device(1), &nonce(1), &list),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn any_flipped_byte_of_the_intro_confirm_statement_fails() {
    let key = device_key();
    let account = new_account();
    let list = names(2);
    let proof =
        IntroConfirmProof::sign(&key, PEER, &account, device(1), &nonce(1), &list).expect("sign");
    let signed = IntroConfirmProof::signed_bytes(PEER, &account, device(1), &nonce(1), &list)
        .expect("bytes");
    assert_eq!(public(&key).verify(&signed, &signature_of(&proof)), Ok(()));
    for index in 0..signed.len() {
        let mut changed = signed.clone();
        changed[index] ^= 0x01;
        assert!(
            public(&key)
                .verify(&changed, &signature_of(&proof))
                .is_err(),
            "byte {index}"
        );
    }
}

#[test]
fn a_truncated_or_extended_intro_statement_fails() {
    let key = device_key();
    let account = new_account();
    let list = names(2);
    let proof =
        IntroConfirmProof::sign(&key, PEER, &account, device(1), &nonce(1), &list).expect("sign");
    let signed = IntroConfirmProof::signed_bytes(PEER, &account, device(1), &nonce(1), &list)
        .expect("bytes");
    let mut extended = signed.clone();
    extended.push(0);
    for changed in [&signed[..signed.len() - 1], &extended[..]] {
        assert!(public(&key).verify(changed, &signature_of(&proof)).is_err());
    }
}

#[test]
fn an_empty_or_over_long_peer_id_is_refused_for_signing_and_verifying() {
    let key = device_key();
    let account = new_account();
    let list = names(1);
    let proof =
        IntroConfirmProof::sign(&key, PEER, &account, device(1), &nonce(1), &list).expect("sign");
    for peer in [&[][..], &[1_u8; 256][..]] {
        assert_eq!(
            IntroConfirmProof::sign(&key, peer, &account, device(1), &nonce(1), &list),
            Err(MailboxProofError::NodePeerId)
        );
        assert_eq!(
            proof.verify(&public(&key), peer, &account, device(1), &nonce(1), &list),
            Err(MailboxProofError::NodePeerId)
        );
    }
}

#[test]
fn a_signature_that_is_not_64_bytes_is_refused_at_parse() {
    for length in [0, 63, 65] {
        assert_eq!(
            IntroConfirmProof::from_bytes(&vec![1; length]),
            Err(MailboxProofError::InvalidSignature)
        );
    }
}

/// ADR 0021 §2.10: one device key, several node-bound domains. Its intro
/// confirm is not a linking confirm, an intro read or a linking close at the
/// same node, nonce and queue, and none of those is an intro confirm.
#[test]
fn an_intro_confirm_is_not_a_linking_confirm_intro_read_or_close_and_back() {
    let key = device_key();
    let account = new_account();
    let list = names(2);
    let queue = queue_of(&account, 1);
    let refused = Err(MailboxProofError::InvalidSignature);
    let confirm =
        IntroConfirmProof::sign(&key, PEER, &account, device(1), &nonce(1), &list).expect("sign");

    // The intro confirm under the other statements.
    let linking = linking_confirm_signed_bytes(PEER, &queue, &nonce(1), &list).expect("bytes");
    assert!(
        public(&key)
            .verify(&linking, &signature_of(&confirm))
            .is_err()
    );
    let as_read = IntroReadProof::from_bytes(confirm.as_bytes()).expect("64 bytes");
    assert_eq!(
        as_read.verify(&public(&key), PEER, &account, device(1), &nonce(1)),
        refused
    );
    let close = node_bound_message(
        LINKING_CLOSE_DOMAIN,
        PEER,
        &[account.as_bytes(), nonce(1).as_bytes()],
    )
    .expect("bytes");
    assert!(
        public(&key)
            .verify(&close, &signature_of(&confirm))
            .is_err()
    );

    // The other statements, signed by the same key, as an intro confirm.
    let read = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    let by_same_key = [
        *key.sign(&linking).expect("sign").as_bytes(),
        *read.as_bytes(),
        *key.sign(&close).expect("sign").as_bytes(),
    ];
    for signature in by_same_key {
        let forged = IntroConfirmProof::from_bytes(&signature).expect("64 bytes");
        assert_eq!(
            forged.verify(&public(&key), PEER, &account, device(1), &nonce(1), &list),
            refused
        );
    }
}

#[test]
fn a_proof_reads_back_from_its_bytes() {
    let key = device_key();
    let proof =
        IntroConfirmProof::sign(&key, PEER, &new_account(), device(1), &nonce(1), &names(1))
            .expect("sign");
    assert_eq!(IntroConfirmProof::from_bytes(proof.as_bytes()), Ok(proof));
}
