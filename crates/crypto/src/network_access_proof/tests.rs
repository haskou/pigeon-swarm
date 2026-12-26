// SPDX-License-Identifier: AGPL-3.0-only
//! The network access proof with real keys and real signatures (ADR 0039 section
//! 2.1). The frozen vector, with an independent oracle, is in
//! `tests/it/network_access_vectors.rs`.

use pigeon_keys::test_support::{libsignal_accepts, with_group_order_added};
use pigeon_proto::mailbox_v1::{INTRO_NOTIFY_DOMAIN, INTRO_READ_DOMAIN};
use pigeon_proto::session_binding::SESSION_BINDING_DOMAIN;

use super::*;
use crate::mothers;

struct Scene {
    network_id: NetworkId,
    node: Vec<u8>,
    client: Vec<u8>,
    key: DeviceAuthKey,
}

fn peer(last: u8) -> Vec<u8> {
    let mut peer_id = vec![0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
    peer_id.resize(38, last);
    peer_id
}

fn scene() -> Scene {
    Scene {
        network_id: NetworkId::new(vec![0x6e; 32]).expect("id"),
        node: peer(1),
        client: peer(2),
        key: DeviceAuthKey::generate_for_tests().expect("device key"),
    }
}

impl Scene {
    fn connection(&self) -> AccessConnection<'_> {
        AccessConnection {
            network_id: &self.network_id,
            node_peer_id: &self.node,
            client_peer_id: &self.client,
        }
    }

    fn proof(&self) -> ProveAccess {
        self.connection()
            .sign(&self.key, &account(), device(3), &nonce(7))
            .expect("sign")
    }
}

fn account() -> AccountId {
    *mothers::account_keys_a().expect("account a").account_id()
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("device id")
}

fn nonce(seed: u8) -> ChallengeNonce {
    ChallengeNonce::new([seed; 32])
}

#[test]
fn a_proof_names_the_device_that_signed_it() {
    let scene = scene();
    let proof = scene.proof();
    let proven = scene.connection().verify(&proof).expect("verifies");
    assert_eq!(proven.account_id(), account().as_bytes());
    assert_eq!(proven.device_id(), device(3));
    assert_eq!(*proven.key(), scene.key.public_key().expect("public key"));
    assert_eq!(proof.nonce, nonce(7));
}

#[test]
fn a_proof_is_worth_nothing_on_another_connection() {
    let scene = scene();
    let proof = scene.proof();
    let other_network = NetworkId::new(vec![0x6f; 32]).expect("id");
    let public = NetworkId::public();
    let (other_node, other_client) = (peer(3), peer(4));
    let here = scene.connection();
    for (name, connection) in [
        (
            "another network",
            AccessConnection {
                network_id: &other_network,
                ..here
            },
        ),
        (
            "the public network",
            AccessConnection {
                network_id: &public,
                ..here
            },
        ),
        (
            "another node",
            AccessConnection {
                node_peer_id: &other_node,
                ..here
            },
        ),
        (
            "another client",
            AccessConnection {
                client_peer_id: &other_client,
                ..here
            },
        ),
        (
            "the two ends exchanged",
            AccessConnection {
                node_peer_id: &scene.client,
                client_peer_id: &scene.node,
                ..here
            },
        ),
    ] {
        assert_eq!(
            connection.verify(&proof),
            Err(NetworkAccessProofError::InvalidSignature),
            "{name}"
        );
    }
}

#[test]
fn a_proof_with_another_value_in_a_field_is_refused() {
    type Change = fn(&mut ProveAccess);
    let scene = scene();
    let changes: [(&str, Change); 5] = [
        ("another account", |proof| proof.account_id[0] ^= 1),
        ("another device", |proof| proof.device_id = 4),
        ("another nonce", |proof| proof.nonce = nonce(8)),
        ("another key", |proof| {
            let other = DeviceAuthPublicKey::stand_in().expect("key");
            proof.device_auth_public_key = other.serialize();
        }),
        ("another signature", |proof| proof.signature[0] ^= 1),
    ];
    for (name, change) in changes {
        let mut proof = scene.proof();
        change(&mut proof);
        assert_eq!(
            scene.connection().verify(&proof),
            Err(NetworkAccessProofError::InvalidSignature),
            "{name}"
        );
    }
}

#[test]
fn a_signature_with_the_group_order_added_is_refused() {
    let scene = scene();
    let mut proof = scene.proof();
    let fields = scene.connection().signed_fields(&proof).expect("fields");
    let signed = [NETWORK_ACCESS_DOMAIN.as_bytes(), &fields].concat();
    proof.signature = with_group_order_added(&proof.signature).expect("s < L");
    assert!(
        libsignal_accepts(&proof.device_auth_public_key, &signed, &proof.signature),
        "libsignal alone accepts s + L"
    );
    assert_eq!(
        scene.connection().verify(&proof),
        Err(NetworkAccessProofError::InvalidSignature)
    );
}

#[test]
fn a_key_that_is_not_canonical_is_refused() {
    let scene = scene();
    let mut high_bit = scene.proof();
    high_bit.device_auth_public_key[32] |= 0x80;
    let mut other_type = scene.proof();
    other_type.device_auth_public_key[0] = 0x06;
    for proof in [high_bit, other_type] {
        assert_eq!(
            scene.connection().verify(&proof),
            Err(NetworkAccessProofError::KeyNotCanonical)
        );
    }
}

#[test]
fn a_device_id_outside_1_to_127_is_refused_before_the_signature() {
    let scene = scene();
    for device_id in [0, 128, 255] {
        let mut proof = scene.proof();
        proof.device_id = device_id;
        assert_eq!(
            scene.connection().verify(&proof),
            Err(NetworkAccessProofError::Statement(
                NetworkAccessError::DeviceIdOutOfRange
            )),
            "device {device_id}"
        );
    }
}

#[test]
fn a_peer_id_of_another_form_is_neither_signed_nor_verified() {
    let mut scene = scene();
    let proof = scene.proof();
    scene.client = vec![0x12, 0x20, 1, 2, 3];
    let refused = Err(NetworkAccessProofError::Statement(
        NetworkAccessError::PeerId,
    ));
    assert_eq!(scene.connection().verify(&proof), refused);
    let signed = scene
        .connection()
        .sign(&scene.key, &account(), device(3), &nonce(7));
    assert_eq!(signed.map(drop), refused.map(drop));
}

#[test]
fn a_signature_of_the_same_key_under_another_domain_is_refused() {
    let scene = scene();
    let mut proof = scene.proof();
    let fields = scene.connection().signed_fields(&proof).expect("fields");
    for other in [
        INTRO_NOTIFY_DOMAIN,
        INTRO_READ_DOMAIN,
        SESSION_BINDING_DOMAIN,
    ] {
        proof.signature = *scene.key.sign(other, &fields).expect("sign").as_bytes();
        assert_eq!(
            scene.connection().verify(&proof),
            Err(NetworkAccessProofError::InvalidSignature),
            "{}",
            other.as_bytes().escape_ascii()
        );
    }
}

#[test]
fn a_log_line_of_a_proven_device_names_nobody() {
    let scene = scene();
    let proven = scene.connection().verify(&scene.proof()).expect("verifies");
    assert_eq!(format!("{proven:?}"), "ProvenDevice { .. }");
}
