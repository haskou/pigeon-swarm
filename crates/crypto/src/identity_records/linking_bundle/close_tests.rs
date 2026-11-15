// SPDX-License-Identifier: AGPL-3.0-only
//! The close proof of ADR 0025 §2.6.5: node-bound, account-bound, nonce-bound,
//! made by the temporary device key and by nothing else.

use pigeon_proto::challenge::ChallengeNonce;

use super::temporary_device_key::TemporaryDeviceAuthKey;
use super::tests::{identity, signed};
use crate::device::DeviceId;
use crate::identity_records::linking_bundle::close_proof::LinkingCloseProof;
use crate::intro_read_proof::IntroReadProof;
use crate::keys::test_support::with_group_order_added;
use crate::mailbox_proof::MailboxProofError;

const NODE: &[u8] = &[0x12, 0x20, 0xAB, 0xCD, 0xEF, 0x01];

fn nonce(fill: u8) -> ChallengeNonce {
    ChallengeNonce::new([fill; 32])
}

#[test]
fn a_close_proof_verifies_for_its_node_account_and_nonce() {
    let identity = identity();
    let bundle = signed(&identity);
    let proof = identity.sign_linking_close(NODE, &nonce(1)).expect("proof");
    assert_eq!(proof.verify(&bundle, NODE, &nonce(1)), Ok(()));
}

#[test]
fn the_signed_bytes_are_domain_length_peer_id_account_and_nonce() {
    let identity = identity();
    let bundle = signed(&identity);
    let proof = identity.sign_linking_close(NODE, &nonce(9)).expect("proof");
    let mut expected = b"pigeon.linking-close.v1".to_vec();
    expected.push(u8::try_from(NODE.len()).expect("short"));
    expected.extend_from_slice(NODE);
    expected.extend_from_slice(identity.temporary_id().as_bytes());
    expected.extend_from_slice(&[9; 32]);
    assert_eq!(expected.len(), 23 + 1 + NODE.len() + 32 + 32);
    let signature =
        crate::device_auth::DeviceAuthSignature::from_bytes(proof.as_bytes()).expect("64 bytes");
    assert!(
        bundle
            .device_auth_public_key()
            .verify(&expected, &signature)
            .is_ok()
    );
}

#[test]
fn a_proof_for_another_node_is_refused() {
    let identity = identity();
    let bundle = signed(&identity);
    let proof = identity.sign_linking_close(NODE, &nonce(1)).expect("proof");
    assert_eq!(
        proof.verify(&bundle, &[0x12, 0x20, 0xAB, 0xCD, 0xEF, 0x02], &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_proof_for_another_account_is_refused() {
    let identity = identity();
    let other = super::tests::identity();
    let proof = identity.sign_linking_close(NODE, &nonce(1)).expect("proof");
    assert_eq!(
        proof.verify(&signed(&other), NODE, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_proof_for_another_nonce_is_refused() {
    let identity = identity();
    let bundle = signed(&identity);
    let proof = identity.sign_linking_close(NODE, &nonce(1)).expect("proof");
    assert_eq!(
        proof.verify(&bundle, NODE, &nonce(2)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_proof_by_another_device_key_is_refused() {
    let identity = identity();
    let bundle = signed(&identity);
    let intruder = TemporaryDeviceAuthKey::generate();
    let proof = LinkingCloseProof::sign(&intruder, &identity.temporary_id(), NODE, &nonce(1))
        .expect("a well-formed proof");
    assert_eq!(
        proof.verify(&bundle, NODE, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_proof_by_the_identity_key_instead_of_the_device_key_is_refused() {
    let identity = identity();
    let bundle = signed(&identity);
    let mut signed_bytes = b"pigeon.linking-close.v1".to_vec();
    signed_bytes.push(u8::try_from(NODE.len()).expect("short"));
    signed_bytes.extend_from_slice(NODE);
    signed_bytes.extend_from_slice(identity.temporary_id().as_bytes());
    signed_bytes.extend_from_slice(&[1; 32]);
    let signature = super::tests::sign_bytes(identity.test_signer(), &signed_bytes);
    let proof = LinkingCloseProof::from_bytes(&signature).expect("64 bytes");
    assert_eq!(
        proof.verify(&bundle, NODE, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn an_intro_read_proof_is_not_a_close_proof_and_the_reverse() {
    let identity = identity();
    let bundle = signed(&identity);
    let device = DeviceId::new(1).expect("device id");
    let read = identity
        .sign_intro_read(NODE, &nonce(1))
        .expect("read proof");
    let as_close = LinkingCloseProof::from_bytes(read.as_bytes()).expect("64 bytes");
    assert_eq!(
        as_close.verify(&bundle, NODE, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
    let close = identity.sign_linking_close(NODE, &nonce(1)).expect("proof");
    let as_read = IntroReadProof::from_bytes(close.as_bytes()).expect("64 bytes");
    assert_eq!(
        as_read.verify_for_account_bytes(
            bundle.device_auth_public_key(),
            NODE,
            identity.temporary_id().as_bytes(),
            device,
            &nonce(1)
        ),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_non_canonical_scalar_is_refused() {
    let identity = identity();
    let bundle = signed(&identity);
    let proof = identity.sign_linking_close(NODE, &nonce(1)).expect("proof");
    let second_encoding = with_group_order_added(proof.as_bytes());
    let changed = LinkingCloseProof::from_bytes(&second_encoding).expect("64 bytes");
    assert_eq!(
        changed.verify(&bundle, NODE, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn an_empty_or_over_long_peer_id_cannot_sign_or_verify() {
    let identity = identity();
    let bundle = signed(&identity);
    for peer in [&[][..], &[7_u8; 256][..]] {
        assert_eq!(
            identity
                .sign_linking_close(peer, &nonce(1))
                .expect_err("refused"),
            MailboxProofError::NodePeerId
        );
        let proof = identity.sign_linking_close(NODE, &nonce(1)).expect("proof");
        assert_eq!(
            proof.verify(&bundle, peer, &nonce(1)),
            Err(MailboxProofError::NodePeerId)
        );
    }
}

#[test]
fn a_proof_of_another_length_is_refused() {
    for length in [0, 63, 65] {
        assert_eq!(
            LinkingCloseProof::from_bytes(&vec![0; length]),
            Err(MailboxProofError::InvalidSignature)
        );
    }
}

#[test]
fn an_intro_read_proof_of_the_temporary_identity_verifies_for_device_one() {
    let identity = identity();
    let proof = identity
        .sign_intro_read(NODE, &nonce(3))
        .expect("read proof");
    assert_eq!(
        proof.verify_for_account_bytes(
            identity.device_auth_public_key(),
            NODE,
            identity.temporary_id().as_bytes(),
            DeviceId::new(1).expect("device id"),
            &nonce(3)
        ),
        Ok(())
    );
}

#[test]
fn an_intro_read_proof_for_another_device_id_is_refused() {
    let identity = identity();
    let proof = identity
        .sign_intro_read(NODE, &nonce(3))
        .expect("read proof");
    assert_eq!(
        proof.verify_for_account_bytes(
            identity.device_auth_public_key(),
            NODE,
            identity.temporary_id().as_bytes(),
            DeviceId::new(2).expect("device id"),
            &nonce(3)
        ),
        Err(MailboxProofError::InvalidSignature)
    );
}
