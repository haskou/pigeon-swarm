// SPDX-License-Identifier: AGPL-3.0-only
//! Adding a contact from a card (`Messenger::add_contact`): a real profile on a
//! `SQLCipher` file, accounts and records really signed, the safety number of
//! the real libsignal fingerprint. Only the nodes are scripted: each card node
//! serves the records its test gives it (`Mesh::serve_record_at`), and the mesh
//! logs what it was asked.

use std::sync::Arc;

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    account::AccountId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    error::RecordError,
    identity_records::{
        AccountKeys, RecordSigner, device_list::DeviceSet, identity_doc::account_of_doc,
    },
    registration_id::RegistrationId,
    safety_number::SafetyNumber,
    work_count,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::RecordKind;

use super::*;
use crate::{
    error::{RecordCause, TransportError},
    profile::{
        ContactTrust,
        own_observation::tests::{Scene, device},
    },
    test_mesh::{Ask, Mesh},
};

const BOB_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
const CAROL_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_c();

/// An account of the tests, with its first device.
struct Peer {
    account: Account,
    device_key: DeviceAuthKey,
}

impl Peer {
    fn new(seed: &[u8; 64]) -> Self {
        Self {
            account: Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap(),
            device_key: DeviceAuthKey::generate_for_tests().unwrap(),
        }
    }

    fn account_id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// The account's keys from its seed pair, as a safety number takes them.
    fn keys(&self) -> AccountKeys {
        self.account.keys().unwrap().clone()
    }

    fn signed<T>(&self, sign: impl FnOnce(&RecordSigner<'_>) -> T) -> T {
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        sign(&RecordSigner::new(&identity, &identity_pq).unwrap())
    }

    fn identity_doc(&self) -> Vec<u8> {
        self.signed(|signer| {
            signer
                .identity_doc(1, network_ids(&[b"public".to_vec()]).unwrap(), None)
                .unwrap()
        })
    }

    fn device_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        self.signed(|signer| crate::test_signing::device_list(signer, version, devices).unwrap())
    }

    /// The first device alone.
    fn first_devices(&self) -> DeviceSet {
        crate::test_seed::first_devices(
            self.account.device_id(),
            self.device_key.public_key().unwrap(),
        )
    }

    /// The first device and a second one with `second` as its key, revoked when
    /// `revoked`.
    fn with_second_device(&self, second: &DeviceAuthPublicKey, revoked: bool) -> DeviceSet {
        let mut devices = self.first_devices();
        devices.add(device(2), *second).unwrap();
        if revoked {
            devices.revoke(second).unwrap();
        }
        devices
    }

    /// The conflict records (mode (a), the test-only signer) of this account:
    /// its identity key with the ML-DSA-87 key of `other`, under this account,
    /// signed by both. Their keys name a third account (spec section 3.13.7).
    fn served_with_pq_key_of(&self, other: &Self) -> Served {
        let identity = self.account.identity().unwrap();
        let foreign_pq = other.account.identity_pq().unwrap();
        let victim = self.account.keys().unwrap();
        let networks = network_ids(&[b"public".to_vec()]).unwrap();
        Served {
            identity_doc: RecordSigner::conflicting_identity_doc_for_tests(
                &identity,
                victim,
                &foreign_pq,
                1,
                networks,
            )
            .unwrap(),
            device_list: RecordSigner::conflicting_device_list_for_tests(
                &identity,
                victim,
                &foreign_pq,
                1,
                &self.first_devices(),
            )
            .unwrap(),
        }
    }

    /// What a node serves for this account at `list_version`.
    fn served(&self, list_version: u64) -> Served {
        Served {
            identity_doc: self.identity_doc(),
            device_list: self.device_list(list_version, &self.first_devices()),
        }
    }

    fn card(&self, addresses: &[&str]) -> ContactCard {
        let addresses: Vec<String> = addresses
            .iter()
            .map(|address| (*address).to_owned())
            .collect();
        ContactCard::new_crypto(&self.account_id(), &addresses).unwrap()
    }
}

/// A node address no other test node has.
fn address(index: u8) -> String {
    format!(
        "/ip4/10.0.0.{index}/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(index)
    )
}

/// The two records a card node serves.
#[derive(Clone)]
struct Served {
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
}

/// Makes the node at `address` serve `served` as the records of `claimed`, the
/// account a card names and the nodes of that card are asked about.
fn serve(mesh: &Mesh, address: &str, claimed: &AccountId, served: &Served) {
    let account = *claimed.as_bytes();
    mesh.serve_record_at(
        address,
        account,
        RecordKind::IdentityDoc,
        served.identity_doc.clone(),
    );
    mesh.serve_record_at(
        address,
        account,
        RecordKind::DeviceList,
        served.device_list.clone(),
    );
}

/// A mesh whose node at `address` serves `served` for the account `claimed`.
fn serving(address: &str, claimed: &AccountId, served: &Served) -> Mesh {
    let mesh: Mesh = Mesh::default();
    serve(&mesh, address, claimed, served);
    mesh
}

/// The messenger of the device `scene` holds, over `mesh`.
fn messenger(mesh: Mesh, scene: &Scene) -> Messenger<'_, Mesh> {
    Messenger::new(mesh, &scene.profile, Arc::new(SystemClock)).unwrap()
}

/// A scene with the baseline of a created account: a device that can send.
fn device_of_an_account() -> Scene {
    let scene = Scene::new();
    scene.baseline();
    scene
}

/// The bytes one safety number hashes (the two fingerprint loops and the two
/// account ids), measured with the same work counter the tests below read.
fn hashed_bytes_of_one_safety_number() -> usize {
    let keys = Peer::new(BOB_SEED).keys();
    work_count::reset();
    SafetyNumber::between(&keys, &keys).unwrap();
    work_count::take().hashed_bytes
}

fn nothing_stored(scene: &Scene, peers: &[&Peer]) {
    for peer in peers {
        let account = peer.account_id();
        assert!(
            scene.profile.contact_crypto(&account).unwrap().is_none(),
            "no contact"
        );
        assert!(
            !scene.profile.is_correspondent_crypto(&account).unwrap(),
            "no correspondent"
        );
    }
}

#[tokio::test]
async fn adding_a_contact_from_a_card_stores_it_as_a_correspondent_and_returns_the_safety_number() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let messenger = messenger(serving(&node, &bob.account_id(), &bob.served(1)), &scene);
    let one_number = hashed_bytes_of_one_safety_number();
    work_count::reset();

    let added = messenger.add_contact(&bob.card(&[&node])).await.unwrap();

    let hashed = work_count::take().hashed_bytes;
    assert_eq!(added.account_id().to_crypto(), bob.account_id());
    assert!(
        scene
            .profile
            .contact_crypto(&bob.account_id())
            .unwrap()
            .is_some()
    );
    assert!(
        scene
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
    let expected = SafetyNumber::between(&scene.keys(), &bob.keys()).unwrap();
    assert_eq!(added.safety_number().digits(), expected.digits());
    let from_bobs_side = SafetyNumber::between(&bob.keys(), &scene.keys()).unwrap();
    assert_eq!(added.safety_number().digits(), from_bobs_side.digits());
    assert!(
        (one_number..2 * one_number).contains(&hashed),
        "exactly one safety number was computed: {hashed} bytes hashed"
    );
}

#[tokio::test]
async fn a_card_claiming_an_account_its_served_identity_doc_does_not_hash_to_stores_nothing() {
    let scene = device_of_an_account();
    let (carol_claimed, bob) = (Peer::new(CAROL_SEED), Peer::new(BOB_SEED));
    let node = address(1);
    // The node answers the claim of Carol with the records of Bob.
    let messenger = messenger(
        serving(&node, &carol_claimed.account_id(), &bob.served(1)),
        &scene,
    );
    let one_number = hashed_bytes_of_one_safety_number();
    work_count::reset();

    let added = messenger.add_contact(&carol_claimed.card(&[&node])).await;

    assert_eq!(
        added.err().map(|error| error.to_string()),
        Some(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)).to_string())
    );
    nothing_stored(&scene, &[&carol_claimed, &bob]);
    assert!(
        work_count::take().hashed_bytes < one_number,
        "no safety number was computed for a card that proved nothing"
    );
}

/// The card claim is checked on the two keys of the served document before the document or the
/// account is used: a node that serves the claimed account's classical key with another PQ key
/// under the claimed account, or the consistent records of another account, is refused with
/// `WrongAccount` by the add and by the send's step 1, no list is asked for and nothing is stored.
#[tokio::test]
async fn a_served_doc_whose_keys_do_not_hash_to_the_card_claim_is_refused() {
    let scene = device_of_an_account();
    let claimed = Peer::new(pigeon_crypto::mothers::provisioning_d());
    let other = Peer::new(pigeon_crypto::mothers::provisioning_e());
    let cases = [
        (
            "the claimed key with another pq key",
            claimed.served_with_pq_key_of(&other),
        ),
        ("the records of another account", other.served(1)),
    ];
    for (name, served) in cases {
        let named = account_of_doc(&served.identity_doc).unwrap();
        let node = address(1);
        let mesh = serving(&node, &claimed.account_id(), &served);
        let messenger = messenger(mesh.clone(), &scene);
        let card = claimed.card(&[&node]);

        let added = messenger.add_contact(&card).await.err();
        let confirmed = messenger.confirm_senders_crypto(&card).await.err();

        for refused in [added, confirmed] {
            assert!(
                matches!(
                    refused,
                    Some(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)))
                ),
                "{name}: {refused:?}"
            );
        }
        let claim = Ask::Doc(*claimed.account_id().as_bytes());
        assert_eq!(
            mesh.asks(),
            [(node.clone(), claim.clone()), (node, claim)],
            "{name}: nothing asked after the claim"
        );
        nothing_stored(&scene, &[&claimed, &other]);
        assert!(
            scene.profile.contact_crypto(&named).unwrap().is_none(),
            "{name}"
        );
        assert!(
            !scene.profile.is_correspondent_crypto(&named).unwrap(),
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_card_whose_identity_doc_signature_does_not_verify_stores_nothing() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let mut served = bob.served(1);
    // The keys and so the account they name are intact: the answer passes the
    // claim check, and only the contact rules (a signature check) refuse it.
    served.identity_doc = pigeon_crypto::mothers::flipped_identity_doc(
        &served.identity_doc,
        pigeon_crypto::mothers::SignatureHalf::Classical,
    );
    let node = address(1);
    let messenger = messenger(serving(&node, &bob.account_id(), &served), &scene);
    let one_number = hashed_bytes_of_one_safety_number();
    work_count::reset();

    let added = messenger.add_contact(&bob.card(&[&node])).await;

    assert!(
        matches!(added, Err(SdkError::PeerRecord(_))),
        "{:?}",
        added.err()
    );
    nothing_stored(&scene, &[&bob]);
    assert!(
        work_count::take().hashed_bytes < one_number,
        "no safety number is computed before the contact rules accept the records"
    );
}

#[tokio::test]
async fn a_card_of_this_own_account_stores_nothing() {
    let scene = device_of_an_account();
    let own_records = Served {
        identity_doc: scene.identity_doc(),
        device_list: scene.list(1, &scene.first_devices()),
    };
    let own_account = scene.account_id();
    let node = address(1);
    let own_card = ContactCard::new_crypto(&own_account, std::slice::from_ref(&node)).unwrap();
    let messenger = messenger(serving(&node, &own_account, &own_records), &scene);

    let added = messenger.add_contact(&own_card).await;

    assert_eq!(added.err(), Some(SdkError::OwnListAsContactList));
    assert!(!scene.profile.is_correspondent_crypto(&own_account).unwrap());
}

#[tokio::test]
async fn a_removed_device_adds_no_contact_and_connects_to_no_node() {
    let scene = Scene::new();
    scene.remove_this_device();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let mesh = serving(&node, &bob.account_id(), &bob.served(1));
    let messenger = messenger(mesh.clone(), &scene);

    let added = messenger.add_contact(&bob.card(&[&node])).await;

    assert_eq!(added.err(), Some(SdkError::OwnDeviceRemoved));
    assert_eq!(mesh.directory_connections(), Vec::<String>::new());
    nothing_stored(&scene, &[&bob]);
}

#[tokio::test]
async fn adding_a_contact_fetches_no_bundle_and_sends_nothing() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let mesh = serving(&node, &bob.account_id(), &bob.served(1));
    let messenger = messenger(mesh.clone(), &scene);

    messenger.add_contact(&bob.card(&[&node])).await.unwrap();

    let bob_account = *bob.account_id().as_bytes();
    assert_eq!(
        mesh.asks(),
        [
            (node.clone(), Ask::Doc(bob_account)),
            (node, Ask::List(bob_account)),
        ]
    );
    assert_eq!(mesh.other_requests(), 0);
    assert_eq!(mesh.node_connections(), 0);
}

#[tokio::test]
async fn adding_a_contact_keeps_a_revocation_that_only_one_card_node_serves() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let (mailbox_node, stale_node, revoking_node) = (address(1), address(2), address(3));
    let doc = bob.identity_doc();
    let second = pigeon_crypto::mothers::device_auth_public_key();
    // Bob's second device is listed by the node that answers first and revoked
    // by the node after it: dropping the second answer would keep it active.
    let stale = Served {
        identity_doc: doc.clone(),
        device_list: bob.device_list(1, &bob.with_second_device(&second, false)),
    };
    let revoking = Served {
        identity_doc: doc,
        device_list: bob.device_list(2, &bob.with_second_device(&second, true)),
    };
    let bob_id = bob.account_id();
    let mesh = serving(&mailbox_node, &bob_id, &bob.served(1));
    serve(&mesh, &stale_node, &bob_id, &stale);
    serve(&mesh, &revoking_node, &bob_id, &revoking);
    let messenger = messenger(mesh.clone(), &scene);

    messenger
        .add_contact(&bob.card(&[&mailbox_node, &stale_node, &revoking_node]))
        .await
        .unwrap();

    let contact = scene
        .profile
        .contact_crypto(&bob.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(contact.device_list_crypto().version(), 2);
    assert!(
        contact
            .device_list_crypto()
            .active_device(device(2))
            .is_none()
    );
    assert_eq!(
        mesh.directory_connections(),
        [stale_node, revoking_node],
        "the node of the mailbox is not an intro node: it is not asked (rule C1)"
    );
}

#[tokio::test]
async fn a_node_that_serves_another_accounts_records_is_one_refused_answer() {
    let scene = device_of_an_account();
    let (bob, carol) = (Peer::new(BOB_SEED), Peer::new(CAROL_SEED));
    let (mailbox_node, lying_node, honest_node) = (address(1), address(2), address(3));
    let bob_id = bob.account_id();
    let mesh = serving(&lying_node, &bob_id, &carol.served(1));
    serve(&mesh, &honest_node, &bob_id, &bob.served(1));
    let messenger = messenger(mesh, &scene);

    let added = messenger
        .add_contact(&bob.card(&[&mailbox_node, &lying_node, &honest_node]))
        .await
        .unwrap();

    assert_eq!(added.account_id().to_crypto(), bob.account_id());
    assert!(
        scene
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
    nothing_stored(&scene, &[&carol]);
}

#[tokio::test]
async fn a_card_none_of_whose_nodes_answers_stores_nothing() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let silent = address(1);
    let mesh: Mesh = Mesh::default();
    mesh.silence(&silent);
    let messenger = messenger(mesh, &scene);

    let added = messenger.add_contact(&bob.card(&[&silent])).await;

    assert_eq!(
        added.err(),
        Some(SdkError::Transport(TransportError::TimedOut))
    );
    nothing_stored(&scene, &[&bob]);
}

#[test]
fn a_received_first_message_computes_no_safety_number() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let served = bob.served(1);
    let one_number = hashed_bytes_of_one_safety_number();
    work_count::reset();

    // What a first message does with the records it carries: the contact rules
    // verify them and the profile stores the sender as a contact.
    scene
        .profile
        .accept_contact_crypto(&bob.account_id(), &served.identity_doc, &served.device_list)
        .unwrap();

    assert!(
        work_count::take().hashed_bytes < one_number,
        "a record received from outside costs no safety number"
    );
    assert!(
        !scene
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
}

#[tokio::test]
async fn re_adding_a_verified_contact_reports_verified() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let served = bob.served(1);
    let first = messenger(serving(&node, &bob.account_id(), &served), &scene)
        .add_contact(&bob.card(&[&node]))
        .await
        .unwrap();
    assert_eq!(first.trust(), ContactTrust::default());
    let device = scene.profile.device_account().unwrap();
    scene
        .profile
        .verify_contact_crypto(
            &device,
            &bob.account_id(),
            &first.safety_number().to_string(),
        )
        .unwrap();

    let again = messenger(serving(&node, &bob.account_id(), &served), &scene)
        .add_contact(&bob.card(&[&node]))
        .await
        .unwrap();

    assert!(again.trust().verified());
    assert!(!again.trust().changed());
}

#[tokio::test]
async fn re_adding_a_changed_contact_reports_changed() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let served = bob.served(1);
    messenger(serving(&node, &bob.account_id(), &served), &scene)
        .add_contact(&bob.card(&[&node]))
        .await
        .unwrap();
    let changed_key = *Peer::new(CAROL_SEED)
        .account
        .identity_pq()
        .unwrap()
        .public_key()
        .unwrap()
        .as_bytes();
    scene
        .profile
        .set_trust_state_for_tests(&bob.account_id(), true, Some(&changed_key), None);

    let again = messenger(serving(&node, &bob.account_id(), &served), &scene)
        .add_contact(&bob.card(&[&node]))
        .await
        .unwrap();

    assert!(again.trust().verified());
    assert!(again.trust().changed());
}
