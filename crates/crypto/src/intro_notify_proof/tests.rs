// SPDX-License-Identifier: AGPL-3.0-only
//! The intro subscribe with real keys and real signatures (ADR 0036 rule 3).
//! The frozen vectors, with an independent oracle, are in
//! `tests/it/notify_proof_vectors.rs`.

use pigeon_proto::mailbox_v1::{INTRO_CONFIRM_DOMAIN, INTRO_READ_DOMAIN};
use pigeon_proto::session_binding::SESSION_BINDING_DOMAIN;
use pigeon_proto::signing_domain::{DeviceAuth, SigningDomain};

use super::*;
use crate::intro_read_proof::IntroReadProof;
use crate::mothers;

const PEER: &[u8] = &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 0xaa, 0xbb];

fn account_a() -> AccountId {
    *mothers::account_keys_a().expect("account a").account_id()
}

fn account_b() -> AccountId {
    *mothers::account_keys_b().expect("account b").account_id()
}

fn device_key() -> DeviceAuthKey {
    DeviceAuthKey::generate_for_tests().expect("device key")
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("device id")
}

/// The subscribe in the 97 bytes a client writes, read back through the one
/// layout of `pigeon-proto`.
fn read_back(bytes: &[u8]) -> IntroNotifySubscribe {
    let layout = IntroNotifyLayout::from_array(bytes.try_into().expect("97 bytes"));
    IntroNotifySubscribe::from_wire(&layout).expect("a signature")
}

/// The 97 bytes a client writes for `subscribe`.
fn written(subscribe: &IntroNotifySubscribe) -> [u8; 97] {
    subscribe.to_wire().encode()
}

fn nonce(seed: u8) -> ChallengeNonce {
    ChallengeNonce::new([seed; 32])
}

fn public(key: &DeviceAuthKey) -> DeviceAuthPublicKey {
    key.public_key().expect("public key")
}

/// A subscribe for (`account_id`, `device_id`) carrying `key`'s signature over
/// `signed` under `domain`.
fn subscribe_over(
    key: &DeviceAuthKey,
    account_id: &[u8; ACCOUNT_ID_LEN],
    device_id: DeviceId,
    domain: SigningDomain<DeviceAuth>,
    signed: &[u8],
) -> IntroNotifySubscribe {
    let mut bytes = account_id.to_vec();
    bytes.push(device_id.get());
    bytes.extend_from_slice(key.sign(domain, signed).expect("sign").as_bytes());
    read_back(&bytes)
}

#[test]
fn the_signed_bytes_are_the_domain_the_peer_id_the_account_the_device_and_the_nonce() {
    let fields = IntroNotifySubscribe::signed_fields(PEER, &[5; 32], 2, &nonce(9)).expect("bytes");
    let signed = [INTRO_NOTIFY_DOMAIN.as_bytes(), &fields].concat();
    assert_eq!(&signed[..22], b"pigeon.intro-notify.v1");
    assert_eq!(signed[22], 8);
    assert_eq!(&signed[23..31], PEER);
    assert_eq!(signed[31..63], [5; 32]);
    assert_eq!(signed[63], 2);
    assert_eq!(signed[64..], [9; 32]);
    assert_eq!(signed.len(), 22 + 1 + PEER.len() + 32 + 1 + 32);
}

#[test]
fn a_signed_subscribe_names_its_queue_and_verifies_under_the_device_key() {
    let key = device_key();
    let account = account_a();
    let subscribe =
        IntroNotifySubscribe::sign(&key, PEER, &account, device(3), &nonce(1)).expect("sign");
    assert_eq!(subscribe.account_id(), account.as_bytes());
    assert_eq!(subscribe.device_id(), 3);
    assert_eq!(subscribe.verify(&public(&key), PEER, &nonce(1)), Ok(()));
}

#[test]
fn a_subscribe_is_refused_under_another_key_or_the_stand_in_key() {
    let account = account_a();
    let subscribe = IntroNotifySubscribe::sign(&device_key(), PEER, &account, device(1), &nonce(1))
        .expect("sign");
    for (other, name) in [
        (public(&device_key()), "another device key"),
        (
            DeviceAuthPublicKey::stand_in().expect("stand-in"),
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

#[test]
fn a_subscribe_is_refused_for_another_node_account_device_or_nonce() {
    let key = device_key();
    let account = account_a();
    let signed = written(
        &IntroNotifySubscribe::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign"),
    );
    let refused = Err(MailboxProofError::InvalidSignature);
    let subscribe = read_back(&signed);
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
    let mut other_account = signed;
    other_account[..32].copy_from_slice(account_b().as_bytes());
    let mut other_device = signed;
    other_device[32] = 2;
    for (bytes, name) in [
        (other_account, "another account"),
        (other_device, "another device"),
    ] {
        let moved = read_back(&bytes);
        assert_eq!(
            moved.verify(&public(&key), PEER, &nonce(1)),
            refused,
            "{name}"
        );
    }
}

#[test]
fn a_read_proof_of_the_same_key_queue_node_and_nonce_is_no_subscribe() {
    let key = device_key();
    let account = account_a();
    let read = IntroReadProof::sign(&key, PEER, &account, device(1), &nonce(1)).expect("read");
    let mut bytes = account.as_bytes().to_vec();
    bytes.push(1);
    bytes.extend_from_slice(read.as_bytes());
    let subscribe = read_back(&bytes);
    assert_eq!(
        subscribe.verify(&public(&key), PEER, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn a_signature_over_another_domain_by_the_same_key_is_refused() {
    let key = device_key();
    let account_bytes = *account_a().as_bytes();
    let signed =
        IntroNotifySubscribe::signed_fields(PEER, &account_bytes, 1, &nonce(1)).expect("bytes");
    for other_domain in [
        INTRO_READ_DOMAIN,
        INTRO_CONFIRM_DOMAIN,
        SESSION_BINDING_DOMAIN,
    ] {
        let subscribe = subscribe_over(&key, &account_bytes, device(1), other_domain, &signed);
        assert_eq!(
            subscribe.verify(&public(&key), PEER, &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "{}",
            other_domain.as_bytes().escape_ascii()
        );
    }
    let own = subscribe_over(
        &key,
        &account_bytes,
        device(1),
        INTRO_NOTIFY_DOMAIN,
        &signed,
    );
    assert_eq!(own.verify(&public(&key), PEER, &nonce(1)), Ok(()));
}

#[test]
fn a_device_id_outside_1_to_127_reads_as_received_and_does_not_verify() {
    let key = device_key();
    let account = account_a();
    let signed = written(
        &IntroNotifySubscribe::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign"),
    );
    for device_byte in [0_u8, 128, 255] {
        let mut outside = signed;
        outside[32] = device_byte;
        let subscribe = read_back(&outside);
        assert_eq!(subscribe.device_id(), device_byte);
        assert_eq!(
            subscribe.verify(&public(&key), PEER, &nonce(1)),
            Err(MailboxProofError::InvalidSignature),
            "device {device_byte}"
        );
    }
}

#[test]
fn a_device_id_outside_1_to_127_with_a_good_signature_still_does_not_verify() {
    // The signature is valid over the bytes of device 0: only the range check
    // refuses it, so the refusal is not the signature's.
    let key = device_key();
    let account_bytes = *account_a().as_bytes();
    let signed =
        IntroNotifySubscribe::signed_fields(PEER, &account_bytes, 0, &nonce(1)).expect("bytes");
    let mut bytes = account_bytes.to_vec();
    bytes.push(0);
    bytes.extend_from_slice(
        key.sign(INTRO_NOTIFY_DOMAIN, &signed)
            .expect("sign")
            .as_bytes(),
    );
    let subscribe = read_back(&bytes);
    assert_eq!(
        subscribe.verify(&public(&key), PEER, &nonce(1)),
        Err(MailboxProofError::InvalidSignature)
    );
}

#[test]
fn the_subscribe_bytes_are_the_account_the_device_then_the_signature_and_read_back() {
    let account = account_a();
    let subscribe = IntroNotifySubscribe::sign(&device_key(), PEER, &account, device(9), &nonce(1))
        .expect("sign");
    let bytes = written(&subscribe);
    assert_eq!(bytes[..32], *account.as_bytes());
    assert_eq!(bytes[32], 9);
    assert_eq!(bytes[33..], *subscribe.proof.as_bytes());
    assert_eq!(read_back(&bytes), subscribe);
}

#[test]
fn a_flipped_bit_in_any_subscribe_byte_is_refused() {
    let key = device_key();
    let account = account_a();
    let bytes = written(
        &IntroNotifySubscribe::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign"),
    );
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
    let key = device_key();
    let account = account_a();
    let subscribe =
        IntroNotifySubscribe::sign(&key, PEER, &account, device(1), &nonce(1)).expect("sign");
    assert_eq!(
        IntroNotifySubscribe::sign(&key, &[], &account, device(1), &nonce(1)),
        Err(MailboxProofError::NodePeerId)
    );
    assert_eq!(
        subscribe.verify(&public(&key), &[1_u8; 256], &nonce(1)),
        Err(MailboxProofError::NodePeerId)
    );
}
