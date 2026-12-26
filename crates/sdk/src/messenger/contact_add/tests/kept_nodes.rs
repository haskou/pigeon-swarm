// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes of a card kept with the contact (ADR 0021 section 2.16.1, item 4), through the two
//! adds of the user and the one maker of a target: which nodes are kept, when they are replaced or
//! deleted, and which nodes the target names. Every state is read after the profile is opened
//! again. The layout of the row is tested in `pigeon-store`; what a send, a grant and a fan-out do
//! is in the session tests.

use pigeon_proto::identity_records::RecordEncodingError;
use pigeon_store::error::{ContactError, StoreError};

use super::*;
use crate::{TargetProvenance, error::StoreCause, messaging_target::KeptNodesChange};

/// The own directory node of the roles of this module, which no card names.
const NAMED: u8 = 9;

/// An account that nodes serve with the same record bytes at every ask, as a real node does: a
/// record signed again is another record of the same version, which the contact rules refuse.
pub(super) struct Known {
    peer: Peer,
    pub(super) served: Served,
}

impl Known {
    pub(super) fn new(seed: &[u8; 64]) -> Self {
        let peer = Peer::new(seed);
        let served = peer.served(1);
        Self { peer, served }
    }

    pub(super) fn account_id(&self) -> AccountId {
        self.peer.account_id()
    }
}

/// Bob's card with the nodes `indexes`, in that order.
fn card(bob: &Known, indexes: &[u8]) -> ContactCard {
    let addresses: Vec<String> = indexes.iter().map(|index| address(*index)).collect();
    ContactCard::new_crypto(&bob.account_id(), &addresses).unwrap()
}

/// A mesh whose nodes `indexes` serve the records of `bob`, and whose nodes `silent` time out.
fn mesh_of(bob: &Known, indexes: &[u8], silent: &[u8]) -> Mesh {
    let mesh: Mesh = Mesh::default();
    for index in indexes {
        serve(&mesh, &address(*index), &bob.account_id(), &bob.served);
    }
    for index in silent {
        mesh.silence(&address(*index));
    }
    mesh
}

/// Adds Bob by a card of the nodes `indexes`, every one of which serves him.
async fn add_by_card(scene: &Scene, bob: &Known, indexes: &[u8]) -> AddedContact {
    messenger(mesh_of(bob, indexes, &[]), scene)
        .add_contact(&crate::NetworkId::public(), &card(bob, indexes))
        .await
        .unwrap()
}

/// Adds Bob by his username, asked at the own directory node.
async fn add_by_username(scene: &Scene, bob: &Known) -> AddedContact {
    messenger(mesh_of(bob, &[NAMED], &[]), scene)
        .add_contact_from_entry(
            &crate::NetworkId::public(),
            &found(&bob.account_id()),
            &roles_at(&address(NAMED)),
        )
        .await
        .unwrap()
}

/// The provenance and the nodes of the target that `roles` give for Bob.
fn target_with(
    scene: &Scene,
    bob: &Known,
    roles: &NodeRoles,
) -> Result<(TargetProvenance, Vec<String>), SdkError> {
    let mesh = Mesh::default();
    let target = messenger(mesh.clone(), scene)
        .target_of_contact(&SdkAccountId::from_crypto(bob.account_id()), roles)?;
    assert_eq!(mesh.connections(), 0, "the store only");
    assert_eq!(target.account_bytes(), bob.account_id().as_bytes());
    let nodes = target.card().node_addresses().map(str::to_owned).collect();
    Ok((target.provenance(), nodes))
}

/// As [`target_with`], for a device that names node [`NAMED`] for both classes.
pub(super) fn target(scene: &Scene, bob: &Known) -> (TargetProvenance, Vec<String>) {
    target_with(scene, bob, &roles_at(&address(NAMED))).unwrap()
}

/// What [`target`] gives for a contact that keeps the nodes `indexes`.
pub(super) fn at_kept(indexes: &[u8]) -> (TargetProvenance, Vec<String>) {
    let nodes = indexes.iter().map(|index| address(*index)).collect();
    (TargetProvenance::KeptNodes, nodes)
}

/// What [`target`] gives for a contact that keeps none.
fn at_the_own_node() -> (TargetProvenance, Vec<String>) {
    (TargetProvenance::Synthesized, vec![address(NAMED)])
}

/// The refusal of a row of kept nodes that does not read back.
fn is_malformed(refused: &SdkError) -> bool {
    matches!(refused, SdkError::Store(StoreCause(error))
        if *error == StoreError::Contact(ContactError::KeptNodesMalformed))
}

#[tokio::test]
async fn a_card_add_keeps_the_intro_nodes_that_answered_and_no_silent_or_mailbox_node() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    let mesh = mesh_of(&bob, &[1, 2, 4], &[3]);

    let added = messenger(mesh, &scene)
        .add_contact(&crate::NetworkId::public(), &card(&bob, &[1, 4, 3, 2]))
        .await
        .unwrap();
    let scene = scene.restart();

    assert_eq!(added.kept_nodes(), KeptNodesChange::Stored);
    assert_eq!(target(&scene, &bob), at_kept(&[4, 2]), "in card order");
}

#[tokio::test]
async fn a_card_of_the_most_nodes_keeps_every_intro_node() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);

    add_by_card(&scene, &bob, &[1, 2, 3, 4]).await;
    let scene = scene.restart();

    assert_eq!(target(&scene, &bob), at_kept(&[2, 3, 4]));
}

/// The records of `bob` with `list` in place of the first list of the account.
fn with_list(bob: &Known, list: Vec<u8>) -> Served {
    Served {
        identity_doc: bob.served.identity_doc.clone(),
        device_list: list,
    }
}

/// Adds Bob by a card whose mailbox node is 1 and whose intro nodes serve `intros`, in that order.
async fn add_served_by(scene: &Scene, bob: &Known, intros: &[(u8, &Served)]) -> AddedContact {
    let mesh = mesh_of(bob, &[1], &[]);
    let mut indexes = vec![1];
    for (index, served) in intros {
        serve(&mesh, &address(*index), &bob.account_id(), served);
        indexes.push(*index);
    }
    messenger(mesh, scene)
        .add_contact(&crate::NetworkId::public(), &card(bob, &indexes))
        .await
        .unwrap()
}

#[tokio::test]
async fn a_node_whose_forged_list_was_refused_is_not_kept_beside_one_that_served_the_contact() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    let mut forged = bob.served.clone();
    *forged.device_list.last_mut().unwrap() ^= 1;

    let added = add_served_by(&scene, &bob, &[(2, &forged), (3, &bob.served)]).await;
    let scene = scene.restart();

    assert_eq!(added.kept_nodes(), KeptNodesChange::Stored);
    assert_eq!(target(&scene, &bob), at_kept(&[3]));

    // The control: the same card is kept whole when both nodes serve the good records.
    add_served_by(&scene, &bob, &[(2, &bob.served), (3, &bob.served)]).await;
    let scene = scene.restart();
    assert_eq!(target(&scene, &bob), at_kept(&[2, 3]));
}

#[tokio::test]
async fn a_node_that_is_behind_the_list_the_contact_got_is_not_kept() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    let newer = with_list(&bob, bob.peer.device_list(2, &bob.peer.first_devices()));

    let added = add_served_by(&scene, &bob, &[(2, &bob.served), (3, &newer)]).await;
    let scene = scene.restart();

    assert_eq!(added.kept_nodes(), KeptNodesChange::Stored);
    assert_eq!(target(&scene, &bob), at_kept(&[3]));
}

#[tokio::test]
async fn an_older_list_that_only_teaches_a_revocation_leaves_the_kept_nodes() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    let second = pigeon_crypto::mothers::device_auth_public_key();
    let list = |version, revoked| {
        let devices = bob.peer.with_second_device(&second, revoked);
        with_list(&bob, bob.peer.device_list(version, &devices))
    };
    add_served_by(&scene, &bob, &[(2, &list(3, false))]).await;

    let added = add_served_by(&scene, &bob, &[(4, &list(2, true))]).await;
    let scene = scene.restart();

    let contact = scene.profile.contact_crypto(&bob.account_id()).unwrap();
    let revoked = contact
        .unwrap()
        .device_list_crypto()
        .active_device(device(2));
    assert!(revoked.is_none(), "the older list taught the revocation");
    assert_eq!(added.kept_nodes(), KeptNodesChange::Unchanged);
    assert_eq!(target(&scene, &bob), at_kept(&[2]));
}

#[tokio::test]
async fn an_add_by_username_keeps_no_node_and_says_that_it_deleted_the_ones_of_a_card() {
    let scene = device_of_an_account();
    let (bob, carol) = (Known::new(BOB_SEED), Known::new(CAROL_SEED));
    add_by_card(&scene, &bob, &[1]).await;
    add_by_card(&scene, &carol, &[2]).await;

    let added = add_by_username(&scene, &bob).await;
    let again = add_by_username(&scene, &bob).await;
    let scene = scene.restart();

    assert_eq!(added.kept_nodes(), KeptNodesChange::Removed);
    assert_eq!(
        again.kept_nodes(),
        KeptNodesChange::None,
        "nothing was kept"
    );
    assert_eq!(target(&scene, &bob), at_the_own_node());
    assert_eq!(target(&scene, &carol), at_kept(&[2]), "another contact");
}

#[tokio::test]
async fn a_card_added_after_a_username_keeps_its_nodes() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    add_by_username(&scene, &bob).await;

    let added = add_by_card(&scene, &bob, &[1]).await;
    let scene = scene.restart();

    assert_eq!(added.kept_nodes(), KeptNodesChange::Stored);
    assert_eq!(target(&scene, &bob), at_kept(&[1]));
}

#[tokio::test]
async fn the_same_card_again_is_unchanged_and_keeps_only_the_nodes_that_answer_now() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    add_by_card(&scene, &bob, &[1, 2, 3]).await;

    let again = add_by_card(&scene, &bob, &[1, 2, 3]).await;
    let one_silent = messenger(mesh_of(&bob, &[2], &[3]), &scene)
        .add_contact(&crate::NetworkId::public(), &card(&bob, &[1, 2, 3]))
        .await
        .unwrap();
    let scene = scene.restart();

    assert_eq!(again.kept_nodes(), KeptNodesChange::Unchanged);
    assert_eq!(one_silent.kept_nodes(), KeptNodesChange::Replaced);
    assert_eq!(target(&scene, &bob), at_kept(&[2]));
}

#[tokio::test]
async fn a_second_card_of_a_verified_contact_replaces_its_nodes_and_nothing_else() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    let first = add_by_card(&scene, &bob, &[1, 2]).await;
    let device = scene.profile.device_account().unwrap();
    scene
        .profile
        .verify_contact_crypto(
            &device,
            &bob.account_id(),
            &first.safety_number().to_string(),
        )
        .unwrap();
    let records = |scene: &Scene| {
        let contact = scene.profile.contact_crypto(&bob.account_id()).unwrap();
        let contact = contact.unwrap();
        (
            *contact.identity_pq_crypto().as_bytes(),
            contact.identity_doc_bytes().to_vec(),
            contact.device_list_bytes().to_vec(),
        )
    };
    let held = records(&scene);

    let second = add_by_card(&scene, &bob, &[3, 4]).await;
    let scene = scene.restart();

    assert_eq!(second.kept_nodes(), KeptNodesChange::Replaced);
    assert!(second.trust().verified());
    assert_eq!(target(&scene, &bob), at_kept(&[4]), "never merged");
    assert_eq!(records(&scene), held, "the keys and the device list");
    assert!(
        scene
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
}

#[tokio::test]
async fn a_refused_add_and_a_card_with_no_answer_leave_the_kept_nodes() {
    let scene = device_of_an_account();
    let (bob, carol) = (Known::new(BOB_SEED), Known::new(CAROL_SEED));
    add_by_card(&scene, &bob, &[1]).await;
    let mut damaged = bob.served.clone();
    *damaged.device_list.last_mut().unwrap() ^= 1;
    let lying = serving(&address(2), &bob.account_id(), &carol.served);
    let damaging = serving(&address(2), &bob.account_id(), &damaged);

    let refusal_of = async |mesh: Mesh| {
        let refused = messenger(mesh, &scene)
            .add_contact(&crate::NetworkId::public(), &card(&bob, &[2]))
            .await;
        refused.unwrap_err()
    };
    assert_eq!(
        refusal_of(lying).await,
        SdkError::PeerRecord(RecordCause(RecordError::WrongAccount))
    );
    assert_eq!(
        refusal_of(damaging).await,
        SdkError::PeerRecord(RecordCause(RecordError::Encoding(
            RecordEncodingError::UnknownFormat(3)
        )))
    );
    assert_eq!(
        refusal_of(mesh_of(&bob, &[], &[2])).await,
        SdkError::Transport(TransportError::TimedOut)
    );
    let scene = scene.restart();

    assert_eq!(target(&scene, &bob), at_kept(&[1]));
}

#[tokio::test]
async fn a_deleted_contact_added_again_has_no_node_of_the_old_card() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    add_by_card(&scene, &bob, &[1]).await;

    scene.profile.delete_contact(&bob.account_id()).unwrap();
    let gone = target_with(&scene, &bob, &roles_at(&address(NAMED)));
    let added = scene.profile.add_contact_from_answers(
        &bob.account_id(),
        &[(&bob.served.identity_doc, &bob.served.device_list)],
    );
    let scene = scene.restart();

    assert!(matches!(gone, Err(SdkError::ProfileNotAContact)));
    assert!(added.is_ok());
    assert_eq!(target(&scene, &bob), at_the_own_node());
}

#[tokio::test]
async fn the_node_that_takes_class_u_alone_is_left_out_of_the_target() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    add_by_card(&scene, &bob, &[1, 2, 3]).await;
    let scene = scene.restart();
    let split = |own| NodeRoles::choose(&[address(own), address(NAMED)]).unwrap();

    assert_eq!(target_with(&scene, &bob, &split(2)).unwrap(), at_kept(&[3]));
    // Controls: another own node takes nothing out, and neither does a node of both classes.
    assert_eq!(
        target_with(&scene, &bob, &split(5)).unwrap(),
        at_kept(&[2, 3])
    );
    assert_eq!(
        target_with(&scene, &bob, &roles_at(&address(2))).unwrap(),
        at_kept(&[2, 3])
    );
}

#[tokio::test]
async fn a_contact_whose_one_kept_node_takes_class_u_alone_is_asked_at_the_directory_node() {
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    add_by_card(&scene, &bob, &[2]).await;
    let scene = scene.restart();
    let split = NodeRoles::choose(&[address(2), address(NAMED)]).unwrap();

    assert_eq!(
        target_with(&scene, &bob, &split).unwrap(),
        at_the_own_node()
    );
}

/// The binary form of `address`, as a card carries it.
fn binary(bob: &Known, address: String) -> Vec<u8> {
    let card = ContactCard::new_crypto(&bob.account_id(), &[address]).unwrap();
    card.node_bytes().next().unwrap().to_vec()
}

/// The stored row of `addresses`, behind the format byte and the count.
fn row(addresses: &[&[u8]]) -> Vec<u8> {
    let mut row = vec![1, u8::try_from(addresses.len()).unwrap()];
    for address in addresses {
        row.push(u8::try_from(address.len()).unwrap());
        row.extend_from_slice(address);
    }
    row
}

#[tokio::test]
async fn a_kept_node_that_is_not_canonical_or_twice_there_makes_no_target_until_an_add_repairs_it()
{
    let scene = device_of_an_account();
    let bob = Known::new(BOB_SEED);
    add_by_card(&scene, &bob, &[1]).await;
    let good = binary(&bob, address(1));
    let elsewhere = binary(&bob, address(1).replace("10.0.0.1", "10.0.0.7"));
    let no_peer_id = &good[..8];
    let plant = |row: &[u8]| {
        scene
            .profile
            .plant_kept_nodes_for_tests(&bob.account_id(), row);
    };
    let roles = roles_at(&address(NAMED));

    for (case, damaged) in [
        ("no peer id", row(&[no_peer_id])),
        ("not a multiaddr", row(&[&[0xff; 12]])),
        ("one peer id at two addresses", row(&[&good, &elsewhere])),
        ("no address", vec![1, 0]),
    ] {
        plant(&damaged);
        let refused = target_with(&scene, &bob, &roles).unwrap_err();
        assert!(is_malformed(&refused), "{case}: {refused:?}");
    }

    // The control: the good address planted the same way makes the target.
    plant(&row(&[&good]));
    assert_eq!(target(&scene, &bob), at_kept(&[1]));

    plant(&[9]);
    let repaired = add_by_card(&scene, &bob, &[2]).await;
    assert_eq!(repaired.kept_nodes(), KeptNodesChange::Replaced);
    assert_eq!(target(&scene, &bob), at_kept(&[2]));
}
