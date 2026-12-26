// SPDX-License-Identifier: AGPL-3.0-only
//! The check of an account proof (ADR 0039 section 2.1): the challenge first, then one
//! signature; and the one proof of a connection. Real keys and signatures.

use std::time::Duration;

use pigeon_crypto::{device_auth::DeviceAuthKey, work_count};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::challenge::CHALLENGE_NONCE_BYTES;

use super::*;
use crate::{
    challenge::ChallengeLimits,
    connection_gate::PrefixLengths,
    directory::test_support::{Account, Device},
    nonce_source::tests::test_source,
    records::members::test_support::peer_id_bytes,
};

const TTL: Duration = Duration::from_secs(30);

struct Scene {
    proofs: AccountProofs,
    challenges: Arc<ChallengeBook>,
    clock: Arc<ManualClock>,
    node: PeerId,
    client: PeerId,
    network: NetworkId,
    alice: Account,
    device: Device,
}

/// The peer id of an Ed25519 key, as on a connection.
fn peer(last: u8) -> PeerId {
    PeerId::from_bytes(&peer_id_bytes(last)).unwrap()
}

impl Scene {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let limits = ChallengeLimits {
            ttl: TTL,
            max_outstanding: 64,
            max_per_peer: 16,
            max_per_prefix: 32,
            prefixes: PrefixLengths::new(24, 64).unwrap(),
        };
        let challenges =
            Arc::new(ChallengeBook::new(limits, clock.clone(), test_source()).unwrap());
        let node = peer(1);
        Self {
            proofs: AccountProofs::new(node, Arc::clone(&challenges)),
            challenges,
            clock,
            node,
            client: peer(2),
            network: NetworkId::new(b"one".to_vec()).unwrap(),
            alice: Account::alice(),
            device: Device::new(1),
        }
    }

    fn asker(&self) -> Asker {
        Asker {
            peer: self.client,
            source: None,
        }
    }

    fn nonce(&self) -> ChallengeNonce {
        let account = self.alice.account_id_bytes();
        self.proofs.challenge(&account, &self.asker()).unwrap()
    }

    /// The proof of the device over `nonce` for this node, client and network.
    fn proof(&self, nonce: &ChallengeNonce) -> ProveAccess {
        self.signed_by(self.device.key(), nonce)
    }

    fn signed_by(&self, key: &DeviceAuthKey, nonce: &ChallengeNonce) -> ProveAccess {
        AccessConnection {
            network_id: &self.network,
            node_peer_id: &self.node.to_bytes(),
            client_peer_id: &self.client.to_bytes(),
        }
        .sign(
            key,
            self.alice.keys().account_id(),
            pigeon_crypto::device::DeviceId::new(1).unwrap(),
            nonce,
        )
        .unwrap()
    }

    /// Whether `proof` proves the account, and the signatures that were checked.
    fn check(&self, proof: &ProveAccess) -> (bool, u32) {
        let _ = work_count::take();
        let proven = self.proofs.check(&self.network, &self.client, proof);
        (
            proven.is_some(),
            work_count::take().classical_signature_checks,
        )
    }
}

#[test]
fn a_good_proof_names_the_account_and_the_device() {
    let scene = Scene::new();
    let proof = scene.proof(&scene.nonce());
    let proven = scene
        .proofs
        .check(&scene.network, &scene.client, &proof)
        .unwrap();
    assert_eq!(proven.account_id(), &scene.alice.account_id_bytes());
    assert_eq!(proven.device_id().get(), 1);
    assert_eq!(
        proven.key().serialize(),
        scene.device.public_key().serialize()
    );
}

#[test]
fn no_signature_is_checked_without_the_challenge_of_the_proof() {
    let scene = Scene::new();
    let nonce = scene.nonce();
    let proof = scene.proof(&nonce);
    assert_eq!(scene.check(&proof), (true, 1));
    assert_eq!(scene.check(&proof), (false, 0), "a used challenge");

    let never = scene.proof(&ChallengeNonce::new([0xee; CHALLENGE_NONCE_BYTES]));
    assert_eq!(scene.check(&never), (false, 0), "a challenge nobody gave");

    let expired = scene.proof(&scene.nonce());
    scene.clock.advance(TTL + Duration::from_millis(1));
    assert_eq!(scene.check(&expired), (false, 0), "an expired challenge");

    let other = Account::bob().account_id_bytes();
    let of_bob = scene.proofs.challenge(&other, &scene.asker()).unwrap();
    assert_eq!(
        scene.check(&scene.proof(&of_bob)),
        (false, 0),
        "of another account"
    );

    let asker = Asker {
        peer: peer(3),
        source: None,
    };
    let account = scene.alice.account_id_bytes();
    let of_another = scene.proofs.challenge(&account, &asker).unwrap();
    assert_eq!(
        scene.check(&scene.proof(&of_another)),
        (false, 0),
        "of another client"
    );

    let for_reading = scene
        .challenges
        .issue(ChallengePurpose::IntroRead, &account, &scene.asker())
        .unwrap();
    assert_eq!(
        scene.check(&scene.proof(&for_reading)),
        (false, 0),
        "for another purpose"
    );
}

#[test]
fn a_bad_signature_uses_the_challenge_up() {
    let scene = Scene::new();
    let nonce = scene.nonce();
    let mut bad = scene.proof(&nonce);
    bad.signature[0] ^= 1;
    assert_eq!(scene.check(&bad), (false, 1));
    assert_eq!(scene.check(&scene.proof(&nonce)), (false, 0));
}

#[test]
fn a_proof_for_another_network_or_node_fails() {
    let scene = Scene::new();
    let elsewhere = Scene {
        network: NetworkId::public(),
        node: peer(4),
        ..Scene::new()
    };
    let nonce = scene.nonce();
    let for_node = AccessConnection {
        network_id: &scene.network,
        node_peer_id: &elsewhere.node.to_bytes(),
        client_peer_id: &scene.client.to_bytes(),
    };
    let device = pigeon_crypto::device::DeviceId::new(1).unwrap();
    let account = scene.alice.keys().account_id();
    let proof = for_node
        .sign(scene.device.key(), account, device, &nonce)
        .unwrap();
    assert_eq!(scene.check(&proof), (false, 1), "another node");

    let nonce = scene.nonce();
    let for_public = AccessConnection {
        network_id: &elsewhere.network,
        node_peer_id: &scene.node.to_bytes(),
        client_peer_id: &scene.client.to_bytes(),
    };
    let proof = for_public
        .sign(scene.device.key(), account, device, &nonce)
        .unwrap();
    assert_eq!(scene.check(&proof), (false, 1), "another network");
}

#[test]
fn a_connection_sends_one_proof_and_is_forgotten_when_it_closes() {
    let scene = Scene::new();
    let proof = scene.proof(&scene.nonce());
    let device = scene
        .proofs
        .check(&scene.network, &scene.client, &proof)
        .unwrap();
    let (first, second) = (
        ConnectionId::new_unchecked(1),
        ConnectionId::new_unchecked(2),
    );
    let mut proofs = ConnectionProofs::default();
    assert!(proofs.device(first).is_none());
    assert!(proofs.begin(first));
    assert!(proofs.device(first).is_none(), "while it is checked");
    assert!(
        !proofs.begin(first),
        "a second one, before the first is checked"
    );
    proofs.proved(first, device);
    assert!(proofs.device(first).is_some_and(|proved| *proved == device));
    assert!(!proofs.begin(first), "a second one, after a good one");
    assert!(proofs.device(second).is_none(), "another connection");
    assert!(proofs.begin(second));
    assert!(!proofs.begin(second), "a second one, after a bad one");

    proofs.forget(first);
    assert!(proofs.device(first).is_none());
    proofs.proved(first, device);
    assert!(
        proofs.device(first).is_none(),
        "the check ended after the close"
    );
}
