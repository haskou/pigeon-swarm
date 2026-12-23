// SPDX-License-Identifier: AGPL-3.0-only
//! Who gets a grant-only message and what it carries (spec section 4.5.7, "The
//! steps are those of blocking"; spec section 4.5.5, way 2; rows W8 and W10):
//! one message per active device of every accepted correspondent account as its
//! verified `DeviceList` stands, never to a revoked key, never to a device of
//! this account, on a bound session that meets the post-quantum floor, carrying
//! the grant of the new write key.

use std::sync::Arc;

use pigeon_core::inbox::OpenOutcome;
use pigeon_crypto::{
    account::AccountId, clock::Clock, device::DeviceId, identity_records::device_list::RemoteDevice,
};
use pigeon_proto::directory::RecordKind;

use super::{
    AFTER_EVERY_DEADLINE, SEED_B, SEED_C,
    mesh::Ask,
    outcomes, outcomes_of,
    queue::Queue,
    scene::{Correspondent, OWN_NODE, Scene},
};
use crate::{
    error::SdkError, grant_node::node_of_address, messenger::RoundOutcome, node_roles::NodeRoles,
};

/// The account and device number pairs, sorted as the queue sorts them.
fn pairs(devices: &[(&Correspondent, u8)]) -> Vec<(AccountId, u8)> {
    let mut pairs: Vec<(AccountId, u8)> = devices
        .iter()
        .map(|(correspondent, device_id)| (correspondent.id(), *device_id))
        .collect();
    pairs.sort_by_key(|(account, device_id)| (*account.as_bytes(), *device_id));
    pairs
}

/// Whether any directory request of the run was about `correspondent`.
fn asked_about(scene: &Scene, correspondent: &Correspondent) -> bool {
    let wanted = *correspondent.id().as_bytes();
    scene.mesh.asks().iter().any(|(_, ask)| match ask {
        Ask::Doc(account) | Ask::List(account) | Ask::Bundle(account, _) => *account == wanted,
    })
}

/// Whether a bundle of any device of `correspondent` was fetched in the run.
fn bundle_fetched_for(scene: &Scene, correspondent: &Correspondent) -> bool {
    let wanted = *correspondent.id().as_bytes();
    scene
        .mesh
        .asks()
        .iter()
        .any(|(_, ask)| matches!(ask, Ask::Bundle(account, _) if *account == wanted))
}

/// A scene with a revoked sibling and a round that is due.
fn due_scene(correspondents: &[(&'static [u8; 64], u8)]) -> Scene {
    let mut scene = Scene::new(b"public", correspondents);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

/// What the first device of correspondent `index` reads in `blob`.
fn opened_by(scene: &Scene, index: usize, blob: &[u8]) -> OpenOutcome {
    let correspondent = &scene.correspondents[index];
    let clock: Arc<dyn Clock> = Arc::new(scene.clock.clone());
    correspondent
        .profile
        .open_first_message_on_a_copy(&correspondent.account, blob, &clock)
}

#[tokio::test]
async fn each_active_device_of_each_accepted_correspondent_gets_one_grant_only_message() {
    let scene = due_scene(&[(SEED_B, 2), (SEED_C, 1)]);
    let (b, c) = (&scene.correspondents[0], &scene.correspondents[1]);

    let run = scene.run().await;

    assert_eq!(run.queue.recipients(), pairs(&[(b, 1), (b, 2), (c, 1)]));
    let messages = run.queue.take_all();
    assert!(
        messages
            .iter()
            .all(|message| message.network == scene.network),
        "every message is for the rotated mailbox"
    );
}

#[tokio::test]
async fn a_contact_that_is_not_an_accepted_correspondent_gets_no_message() {
    let scene = due_scene(&[(SEED_B, 1)]);
    let stranger = scene.correspondent(SEED_C, 1, &[b"public".to_vec()]);
    scene.acquaint(&stranger);

    let run = scene.run().await;

    assert_eq!(
        run.queue.recipients(),
        pairs(&[(&scene.correspondents[0], 1)])
    );
    assert!(
        !asked_about(&scene, &stranger),
        "nothing was fetched for it"
    );
}

#[tokio::test]
async fn a_device_the_held_list_revokes_gets_no_message_even_when_a_node_serves_the_older_list() {
    let scene = due_scene(&[(SEED_B, 2)]);
    let b = &scene.correspondents[0];
    // The contact learns a list that revokes device 2; the node still serves
    // the first list, in which device 2 is active.
    scene
        .profile
        .accept_contact_crypto(&b.id(), &b.identity_doc, &b.list_revoking(2, 2))
        .unwrap();

    let run = scene.run().await;

    assert_eq!(run.queue.recipients(), pairs(&[(b, 1)]));
    assert!(
        !scene.mesh.asks().contains(&(
            super::scene::NAMED_NODE.to_owned(),
            Ask::Bundle(*b.id().as_bytes(), 2)
        )),
        "no bundle of the revoked device was fetched"
    );
}

/// No device of the held list had its turn, because there is none: the contact
/// may have listed a new one since.
#[tokio::test]
async fn a_correspondent_whose_held_list_has_no_active_device_is_asked_for_its_list() {
    let scene = due_scene(&[(SEED_B, 1)]);
    let b = &scene.correspondents[0];
    scene
        .profile
        .accept_contact_crypto(&b.id(), &b.identity_doc, &b.list_revoking(2, 1))
        .unwrap();

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert!(
        scene.mesh.asks().contains(&(
            super::scene::NAMED_NODE.to_owned(),
            Ask::List(*b.id().as_bytes())
        )),
        "its list was fetched"
    );
    assert_eq!(run.queue.recipients(), Vec::new());
}

#[tokio::test]
async fn no_message_goes_to_a_device_of_this_account() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.grow_own_list(3);
    scene.advance(AFTER_EVERY_DEADLINE);
    // The own account is, by mistake, a held contact and an accepted
    // correspondent: its devices are still not grantees.
    let own = scene.account.account_id().unwrap();
    let published = scene
        .profile
        .published_records_crypto(&own)
        .unwrap()
        .unwrap();
    let (doc, list) = published.records_to_hand_out().unwrap();
    scene
        .profile
        .add_contact_from_answers(&own, &[(doc, list)])
        .unwrap();

    let run = scene.run().await;

    assert_eq!(
        run.queue.recipients(),
        pairs(&[(&scene.correspondents[0], 1)]),
        "only the correspondent is a grantee"
    );
}

#[tokio::test]
async fn a_correspondent_whose_identity_doc_does_not_list_the_network_gets_no_message() {
    let mut scene = Scene::new(b"public", &[]);
    let elsewhere = scene.correspondent(SEED_B, 1, &[b"other".to_vec()]);
    scene.befriend(&elsewhere);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);

    let run = scene.run().await;

    assert_eq!(run.queue.recipients(), Vec::new());
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "the mailbox is rotated"
    );
    assert!(
        !bundle_fetched_for(&scene, &elsewhere),
        "no bundle was fetched for it"
    );
}

#[tokio::test]
async fn the_grant_in_a_message_is_the_new_write_key_of_the_accepted_registration() {
    let scene = due_scene(&[(SEED_B, 1)]);

    scene.run_delivering().await.unwrap();

    let mut outcome = opened_by(&scene, 0, &scene.delivered_to(0));
    assert!(outcome.is_control(), "a grant-only message has no text");
    let grant = outcome
        .take_write_grant()
        .expect("the message carries a grant");
    assert_eq!(grant.network_id(), &scene.network);
    assert_eq!(grant.registration_version(), 2);
    assert!(
        grant
            .check_registration(&scene.accepted_registration())
            .is_ok(),
        "mailbox, version and write key are those the node accepted"
    );
    assert_eq!(
        grant.node(),
        &node_of_address(OWN_NODE).unwrap(),
        "the grant names the node the new key is registered at"
    );
}

/// Killer: roles whose own node is no canonical address cannot be named in a grant, so the round
/// stops before it moves anything: no registration, no message, the mailbox stays at its version.
#[tokio::test]
async fn a_round_whose_own_node_cannot_be_named_in_a_grant_moves_nothing() {
    let scene = due_scene(&[(SEED_B, 1)]);
    let before = scene.mailbox().registration_version();
    let roles = NodeRoles::choose(&["own-node".to_owned()]).unwrap();
    let queue = Queue::default().logging_into(scene.mesh.clone());

    let refused = scene.run_with(&roles, &queue).await;

    assert!(
        matches!(refused, Err(SdkError::GrantNodeInvalid)),
        "{refused:?}"
    );
    assert!(
        scene.mesh.registered_versions().is_empty(),
        "nothing registered"
    );
    assert!(queue.take_all().is_empty(), "no message queued");
    assert_eq!(scene.mailbox().registration_version(), before);
}

#[tokio::test]
async fn a_grant_only_message_opens_on_a_post_quantum_session_that_meets_the_floor() {
    let scene = due_scene(&[(SEED_B, 1)]);

    scene.run_delivering().await.unwrap();

    // The floor is held by the session stores of both parties: every record
    // they keep must meet it (`crates/crypto/src/session/floor.rs`, `meets()` at
    // `store_session`). A message that opens as a bound control message was
    // sealed on a record the sender's store kept and was opened on a record the
    // receiver's store kept, so both met the floor: PQXDH and SPQR.
    let outcome = opened_by(&scene, 0, &scene.delivered_to(0));
    assert!(outcome.is_control());
    assert_eq!(
        outcome.provenance(),
        pigeon_crypto::session::provenance::SessionProvenance::BoundNotConfirmed
    );
}

#[tokio::test]
async fn a_second_round_registers_the_next_version_with_a_new_key_and_its_grant_carries_it() {
    let mut scene = due_scene(&[(SEED_B, 1)]);
    scene.run().await.report.unwrap();
    assert_eq!(scene.mesh.registered_versions(), vec![2], "the first round");
    let first = scene.accepted_registration();

    // Another sibling is revoked and its deadline passes: the run starts a new
    // round while the registration of the first one is still the stored one.
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let report = scene.run_delivering().await;

    assert_eq!(outcomes_of(&report), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2, 3]);
    let second = scene.accepted_registration();
    assert_eq!(second.version(), 3);
    assert_ne!(
        second.write_public_key(),
        first.write_public_key(),
        "the second round makes a new write key of its own"
    );
    let mut outcome = opened_by(&scene, 0, &scene.delivered_to(0));
    let grant = outcome
        .take_write_grant()
        .expect("the message carries a grant");
    assert_eq!(grant.registration_version(), 3);
    assert!(
        grant.check_registration(&second).is_ok(),
        "the grant is the key of the second registration, not the first"
    );
}

#[tokio::test]
async fn a_newer_list_a_node_serves_replaces_the_held_one_for_the_recipients() {
    let scene = due_scene(&[(SEED_B, 2)]);
    let b = &scene.correspondents[0];
    // The contact holds the first list, in which device 2 is active; the node
    // serves a newer one that revokes it.
    scene.mesh.serve_record(
        *b.id().as_bytes(),
        RecordKind::DeviceList,
        b.list_revoking(2, 2),
    );

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(run.queue.recipients(), pairs(&[(b, 1)]));
}

#[tokio::test]
async fn a_device_that_cannot_be_sealed_for_is_skipped_and_the_round_completes() {
    let scene = due_scene(&[(SEED_B, 2)]);
    let b = &scene.correspondents[0];
    // The bundle of device 2 has a Kyber prekey of another key type: no session
    // at the floor can start with it. The other device still gets its message.
    scene
        .mesh
        .serve_a_bundle_below_the_floor(*b.id().as_bytes(), 2);

    let report = scene.run_delivering().await;

    assert_eq!(outcomes_of(&report), vec![RoundOutcome::Completed]);
    assert_eq!(
        scene.mesh.intro_recipients(),
        vec![(*b.id().as_bytes(), 1)],
        "device 2 was passed over at sealing, device 1 got its message"
    );
}

#[tokio::test]
async fn a_newer_list_a_node_serves_that_adds_a_device_gives_it_a_message() {
    // The contact holds a list with devices 1 and 2; the node serves a newer
    // one that adds device 3, whose bundle it serves too: the recipients are
    // the devices the list stands at now (spec section 3.2.1, row W8).
    let mut scene = Scene::new(b"public", &[]);
    let b = scene.correspondent(SEED_B, 3, &[b"public".to_vec()]);
    scene
        .profile
        .add_contact_from_answers(&b.id(), &[(&b.identity_doc, &b.list_of(1, &[1, 2]))])
        .unwrap();
    scene.mesh.serve_record(
        *b.id().as_bytes(),
        RecordKind::DeviceList,
        b.list_of(2, &[1, 2, 3]),
    );
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(run.queue.recipients(), pairs(&[(&b, 1), (&b, 2), (&b, 3)]));
}

/// The active holder of device `device_id` in the contact the profile of `scene`
/// holds for `correspondent`.
fn held_device(scene: &Scene, correspondent: &Correspondent, device_id: u8) -> RemoteDevice {
    scene
        .profile
        .contact_crypto(&correspondent.id())
        .unwrap()
        .unwrap()
        .device_list_crypto()
        .active_device(DeviceId::new(device_id).unwrap())
        .expect("an active device of the held list")
}

// What the learning fetch of a round records as fetched in this open (ADR 0002
// section 2.10): every active device of the list the rules accepted, and
// nothing after a refusal. Device 2 has a bundle below the floor, so no seal
// reaches it and only the learning fetch can have recorded it.

#[tokio::test]
async fn a_list_the_rules_accept_is_recorded_for_every_active_device_it_shows() {
    let scene = due_scene(&[(SEED_B, 2)]);
    let b = &scene.correspondents[0];
    scene
        .mesh
        .serve_a_bundle_below_the_floor(*b.id().as_bytes(), 2);
    let (first, second) = (held_device(&scene, b, 1), held_device(&scene, b, 2));
    assert!(
        !scene.profile.list_fetched_for_a_test(&second),
        "control: nothing is recorded before the round"
    );

    scene.run().await;

    assert!(scene.profile.list_fetched_for_a_test(&first));
    assert!(
        scene.profile.list_fetched_for_a_test(&second),
        "the device no seal reached is recorded by the learning fetch"
    );
}

#[tokio::test]
async fn a_node_that_holds_no_list_records_no_device() {
    let scene = due_scene(&[(SEED_B, 2)]);
    let b = &scene.correspondents[0];
    scene
        .mesh
        .serve_a_bundle_below_the_floor(*b.id().as_bytes(), 2);
    scene
        .mesh
        .withhold_record(*b.id().as_bytes(), RecordKind::DeviceList);

    let run = scene.run().await;

    assert_eq!(
        outcomes(&run),
        vec![RoundOutcome::Completed],
        "a node that holds no list is a refusal: the round goes on from the held list"
    );
    assert!(
        !scene
            .profile
            .list_fetched_for_a_test(&held_device(&scene, b, 1))
    );
    assert!(
        !scene
            .profile
            .list_fetched_for_a_test(&held_device(&scene, b, 2))
    );
}

#[tokio::test]
async fn a_list_the_contact_rules_refuse_records_no_device() {
    let scene = due_scene(&[(SEED_B, 2), (SEED_C, 1)]);
    let (b, c) = (&scene.correspondents[0], &scene.correspondents[1]);
    scene
        .mesh
        .serve_a_bundle_below_the_floor(*b.id().as_bytes(), 2);
    // The node answers for B with the list of C: signed, but not by B.
    scene.mesh.serve_record(
        *b.id().as_bytes(),
        RecordKind::DeviceList,
        c.device_list.clone(),
    );

    scene.run().await;

    assert!(
        !scene
            .profile
            .list_fetched_for_a_test(&held_device(&scene, b, 1))
    );
    assert!(
        !scene
            .profile
            .list_fetched_for_a_test(&held_device(&scene, b, 2))
    );
}
