// SPDX-License-Identifier: AGPL-3.0-only
//! Adding a contact from a card (`Messenger::add_contact`): a real profile on a
//! `SQLCipher` file, accounts and records really signed, the safety number of
//! the real libsignal fingerprint. Only the nodes are scripted: each card node
//! serves the records its test gives it (`Mesh::serve_record_at`), and the mesh
//! logs what it was asked.

use std::sync::Arc;

use pigeon_crypto::{
    account::AccountId, error::RecordError, handle::name::HandleName,
    identity_records::identity_doc::account_of_doc, safety_number::SafetyNumber, work_count,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::RecordKind;

use super::*;
use crate::{
    error::{RecordCause, TransportError},
    profile::{
        ContactTrust,
        own_observation::tests::{Scene, device},
        username::AccountHandle,
    },
    test_profile_net::{Peer, Served},
    test_support::mesh::{Ask, Mesh},
};

mod asked_together;
mod changed;
mod kept_nodes;
mod readd;
mod request_texts;

const BOB_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
const CAROL_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_c();

/// A node address no other test node has.
fn address(index: u8) -> String {
    format!(
        "/ip4/10.0.0.{index}/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(index)
    )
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

    let added = messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await
        .unwrap();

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
    assert_eq!(
        scene.profile.contact_username(&bob.account_id()).unwrap(),
        None,
        "a card carries no username"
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

    let added = messenger
        .add_contact(&crate::NetworkId::public(), &carol_claimed.card(&[&node]))
        .await;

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

        let added = messenger
            .add_contact(&crate::NetworkId::public(), &card)
            .await
            .err();
        let confirmed = messenger
            .confirm_senders_crypto(
                crate::NetworkId::public().as_proto(),
                &crate::MessagingTarget::from(&card),
            )
            .await
            .err();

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

    let added = messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await;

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

    let added = messenger
        .add_contact(&crate::NetworkId::public(), &own_card)
        .await;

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

    let added = messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await;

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

    messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await
        .unwrap();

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
        .add_contact(
            &crate::NetworkId::public(),
            &bob.card(&[&mailbox_node, &stale_node, &revoking_node]),
        )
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
        .add_contact(
            &crate::NetworkId::public(),
            &bob.card(&[&mailbox_node, &lying_node, &honest_node]),
        )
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

    let added = messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&silent]))
        .await;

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
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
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
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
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
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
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
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await
        .unwrap();

    assert!(again.trust().verified());
    assert!(again.trust().changed());
}

/// The entry a lookup of a username found for `account`.
fn found(account: &AccountId) -> AccountHandle {
    AccountHandle {
        account_id: *account.as_bytes(),
        name: HandleName::from_canonical(b"bob").unwrap(),
        version: 1,
        published_at: 1_800_000_000,
    }
}

/// The roles of one node at `address`, which takes both classes.
fn roles_at(address: &str) -> NodeRoles {
    NodeRoles::choose(&[address.to_owned()]).unwrap()
}

#[tokio::test]
async fn a_found_entry_becomes_a_contact_through_the_checks_of_a_card() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let node = address(1);
    let mesh = serving(&node, &bob.account_id(), &bob.served(1));
    let messenger = messenger(mesh.clone(), &scene);

    let added = messenger
        .add_contact_from_entry(
            &crate::NetworkId::public(),
            &found(&bob.account_id()),
            &roles_at(&node),
        )
        .await
        .unwrap();

    assert_eq!(added.account_id().to_crypto(), bob.account_id());
    assert_eq!(added.trust(), ContactTrust::default());
    let expected = SafetyNumber::between(&scene.keys(), &bob.keys()).unwrap();
    assert_eq!(added.safety_number().digits(), expected.digits());
    assert!(
        scene
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
    assert_eq!(
        scene.profile.contact_username(&bob.account_id()).unwrap(),
        Some(HandleName::from_canonical(b"bob").unwrap()),
        "the name of the entry is kept as the label of the contact"
    );
    let bob_account = *bob.account_id().as_bytes();
    assert_eq!(
        mesh.asks(),
        [
            (node.clone(), Ask::Doc(bob_account)),
            (node, Ask::List(bob_account)),
        ],
        "the document and the list are asked of the directory node of the roles, nothing else"
    );
    assert_eq!(mesh.other_requests(), 0);
}

#[tokio::test]
async fn an_entry_whose_served_identity_doc_does_not_hash_to_its_account_stores_nothing() {
    let scene = device_of_an_account();
    let (carol_entry, bob) = (Peer::new(CAROL_SEED), Peer::new(BOB_SEED));
    let node = address(1);
    // The node answers the account of the entry with the records of Bob.
    let mesh = serving(&node, &carol_entry.account_id(), &bob.served(1));
    let messenger = messenger(mesh.clone(), &scene);
    let one_number = hashed_bytes_of_one_safety_number();
    work_count::reset();

    let added = messenger
        .add_contact_from_entry(
            &crate::NetworkId::public(),
            &found(&carol_entry.account_id()),
            &roles_at(&node),
        )
        .await;

    assert!(
        matches!(
            added,
            Err(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)))
        ),
        "{:?}",
        added.err()
    );
    nothing_stored(&scene, &[&carol_entry, &bob]);
    assert!(
        work_count::take().hashed_bytes < one_number,
        "no safety number was computed for an entry that proved nothing"
    );
    assert_eq!(mesh.asks().len(), 1, "nothing is asked after the claim");
}
