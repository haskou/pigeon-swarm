// SPDX-License-Identifier: AGPL-3.0-only
//! What the fan-out refuses to do: a correspondent whose records do not prove
//! the carried account, one that cannot be fetched, a revoked device, and a
//! carried account of which no grant is held. A device whose own grant is not
//! held is refused nothing.

use pigeon_core::registration::{FIRST_VERSION, network_ids};
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::{device::DeviceId, identity_records::device_list::DeviceSet, mothers};
use pigeon_proto::directory::RecordKind;

use super::{SEED_B, SEED_C, Scene, intros_to, run, two_node_roles};
use crate::{
    identifiers::NetworkId as SdkNetworkId, profile::test_mailboxes::register_at_the_test_node,
};

#[tokio::test]
async fn a_doc_with_the_right_classical_key_and_a_foreign_pq_key_is_refused_before_anything_is_sent()
 {
    let scene = Scene::new(&[(SEED_B, 1)]);
    let victim = &scene.correspondents[0];
    // The classical key of the carried account with the ML-DSA-87 key of
    // another seed: its keys hash to a third account (spec section 3.13.7).
    let foreign = pigeon_core::account::Account::from_seed_bytes(
        mothers::provisioning_e(),
        pigeon_crypto::registration_id::RegistrationId::generate(),
    )
    .unwrap();
    let conflicting = RecordSigner::conflicting_identity_doc_for_tests(
        &victim.account.identity().unwrap(),
        victim.account.keys().unwrap(),
        &foreign.identity_pq().unwrap(),
        FIRST_VERSION,
        network_ids(&[b"public".to_vec()]).unwrap(),
    )
    .unwrap();
    scene
        .mesh
        .serve_record(victim.bytes(), RecordKind::IdentityDoc, conflicting);

    let report = run(&scene).await;

    assert_eq!(report.sent(), 0);
    assert_eq!(report.pending(), 1);
    assert!(
        scene
            .profile
            .contact_crypto(&victim.id())
            .unwrap()
            .is_none(),
        "no contact row"
    );
    assert_eq!(
        scene.mesh.asks_about(victim.bytes()),
        1,
        "only the IdentityDoc is asked: the account is compared before the list is fetched"
    );
    assert_eq!(scene.mesh.bundle_fetches(), 0);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 1);
}

#[tokio::test]
async fn a_correspondent_the_node_does_not_hold_stays_pending_and_the_next_one_is_granted() {
    let scene = Scene::new(&[(SEED_B, 1), (SEED_C, 1)]);
    let (missing, held) = (&scene.correspondents[0], &scene.correspondents[1]);
    scene.mesh.hide(missing.bytes());

    let report = run(&scene).await;

    assert_eq!(report.pending(), 1);
    assert_eq!(report.completed(), 1);
    assert_eq!(intros_to(&scene, missing, 1), 0);
    assert_eq!(intros_to(&scene, held, 1), 1);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    let left = scene.profile.pending_fanouts().unwrap().records;
    assert_eq!(left.len(), 1);
    assert_eq!(*left[0].account(), missing.bytes());
}

#[tokio::test]
async fn a_device_with_no_carried_grant_gets_the_message_too() {
    let mut scene = Scene::new(&[]);
    let correspondent = scene.correspondent(SEED_B, 2, 1);
    scene.carry_with_grants(&correspondent, &[1]);
    scene.correspondents.push(correspondent);
    let correspondent = &scene.correspondents[0];

    let report = run(&scene).await;

    assert_eq!(intros_to(&scene, correspondent, 1), 1);
    assert_eq!(intros_to(&scene, correspondent, 2), 1);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!((report.sent(), report.completed()), (2, 1));
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 0);
}

/// Nothing of the own mailbox of this device went to it: its first message carries the grant.
#[tokio::test]
async fn a_carried_account_without_a_held_grant_is_stored_and_told_nothing() {
    let mut scene = Scene::new(&[]);
    let correspondent = scene.correspondent(SEED_B, 1, 1);
    scene.carry_with_grants(&correspondent, &[]);
    scene.correspondents.push(correspondent);
    let correspondent = &scene.correspondents[0];

    let report = run(&scene).await;

    let held = scene.profile.contact_crypto(&correspondent.id()).unwrap();
    assert!(held.is_some(), "it is a contact now");
    assert_eq!(scene.mesh.bundle_fetches(), 0);
    assert_eq!(scene.mesh.intro_attempts(), 0);
    let counts = (report.sent(), report.completed(), report.pending());
    assert_eq!(counts, (0, 1, 0));
}

#[tokio::test]
async fn a_device_the_served_list_revokes_gets_nothing() {
    let scene = Scene::new(&[(SEED_B, 2)]);
    let correspondent = &scene.correspondents[0];
    let mut devices = Scene::devices_of(correspondent);
    devices.revoke(&correspondent.key(2)).unwrap();
    scene.serve_list(correspondent, FIRST_VERSION + 1, &devices);

    let report = run(&scene).await;

    assert_eq!(intros_to(&scene, correspondent, 1), 1);
    assert_eq!(intros_to(&scene, correspondent, 2), 0);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(scene.mesh.bundle_fetches_of(correspondent.bytes(), 2), 0);
    assert_eq!(report.completed(), 1);
}

#[tokio::test]
async fn a_device_that_is_new_in_the_list_is_asked_for_and_keeps_the_record_while_no_bundle_is_served()
 {
    let scene = Scene::new(&[(SEED_B, 1)]);
    let correspondent = &scene.correspondents[0];
    let mut devices: DeviceSet = Scene::devices_of(correspondent);
    let newcomer = mothers::device_auth_public_key();
    devices.add(DeviceId::new(3).unwrap(), newcomer).unwrap();
    scene.serve_list(correspondent, FIRST_VERSION + 1, &devices);

    let report = run(&scene).await;

    assert_eq!(intros_to(&scene, correspondent, 1), 1);
    assert_eq!(scene.mesh.bundle_fetches_of(correspondent.bytes(), 3), 1);
    assert_eq!(intros_to(&scene, correspondent, 3), 0);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!((report.completed(), report.pending()), (0, 1));
}

/// Who the other devices are is read from the own list a node serves, never
/// guessed: with none served the account is still to be told.
#[tokio::test]
async fn the_own_account_stays_pending_while_no_node_serves_its_list() {
    let scene = Scene::new(&[]);
    let own = *scene.account.account_id().unwrap().as_bytes();
    scene.profile.plant_fanout(&own).unwrap();

    let report = run(&scene).await;

    assert_eq!((report.completed(), report.pending()), (0, 1));
    assert_eq!(scene.mesh.intro_recipients(), Vec::new());
    assert!(scene.profile.stored_fanout(&own).unwrap().is_some());
}

#[tokio::test]
async fn a_damaged_fan_out_record_stays_pending_and_is_neither_read_nor_changed() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    let good = &scene.correspondents[0];
    let damaged = [0xEE_u8; 32];
    let value = [0xFF_u8, 1, 2, 3];
    scene
        .profile
        .plant_damaged_fanout(&damaged, &value)
        .unwrap();

    let report = run(&scene).await;

    assert_eq!(report.pending(), 1, "the damaged record is pending");
    assert_eq!(report.completed(), 1, "the good record is served");
    assert_eq!(intros_to(&scene, good, 1), 1);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(
        scene.mesh.asks_about(damaged),
        0,
        "nothing is asked about it"
    );
    assert_eq!(
        scene.profile.stored_fanout(&damaged).unwrap().as_deref(),
        Some(value.as_slice()),
        "its stored bytes are neither overwritten nor deleted"
    );
    assert_eq!(scene.profile.pending_fanouts().unwrap().malformed, 1);
}

/// Nobody can be told by a record that does not read, so the network waits as with anybody else who
/// is left; with nobody left it does not.
#[tokio::test]
async fn a_run_that_left_only_a_damaged_record_makes_the_network_wait() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    register_at_the_test_node(&scene.profile, &scene.network);
    let messenger = scene.messenger();
    let network = SdkNetworkId::from_proto(scene.network.clone());
    let roles = two_node_roles();
    let waits = || {
        let grant = messenger.grant_now(&scene.network).unwrap().unwrap();
        let clock = messenger.clock.as_ref();
        messenger
            .rotation
            .fan_out_waits(&scene.network, &grant, clock)
    };

    let all_told = messenger.fan_out_grants(&network, &roles).await.unwrap();
    assert_eq!((all_told.completed(), all_told.pending()), (1, 0));
    assert!(!waits(), "nobody is left");

    scene
        .profile
        .plant_damaged_fanout(&[0xEE; 32], &[0xFF, 1, 2, 3])
        .unwrap();
    let left = messenger.fan_out_grants(&network, &roles).await.unwrap();
    assert_eq!((left.completed(), left.pending()), (0, 1));
    assert!(waits(), "the damaged record is left");
}

#[tokio::test]
async fn a_held_grant_whose_key_does_not_open_still_shows_who_is_to_be_told() {
    let mut scene = Scene::new(&[]);
    let correspondent = scene.correspondent(SEED_B, 1, 1);
    scene
        .profile
        .add_correspondent_crypto(&correspondent.id())
        .unwrap();
    scene.profile.plant_fanout(&correspondent.bytes()).unwrap();
    let (device_id, key) = correspondent.devices[0];
    scene.hold_unopenable_grant(&correspondent, device_id, &key);
    scene.correspondents.push(correspondent);
    let correspondent = &scene.correspondents[0];

    let report = run(&scene).await;

    assert_eq!(scene.mesh.put_attempts(correspondent.mailbox(1)), 0);
    assert_eq!(intros_to(&scene, correspondent, 1), 1);
    assert_eq!((report.completed(), report.pending()), (1, 0));
}

#[tokio::test]
async fn a_list_the_contact_rules_refuse_records_no_device_of_the_account() {
    let scene = Scene::new(&[(SEED_B, 1), (SEED_C, 1)]);
    let (victim, other) = (&scene.correspondents[0], &scene.correspondents[1]);
    let device = victim
        .profile
        .published_records_crypto(&victim.id())
        .unwrap()
        .unwrap()
        .device_list_crypto()
        .active_device(DeviceId::new(1).unwrap())
        .unwrap();
    // The node answers for the victim with the list of another account: signed,
    // but not by the victim.
    scene.mesh.serve_record(
        victim.bytes(),
        RecordKind::DeviceList,
        scene.mesh.record(other.bytes(), RecordKind::DeviceList),
    );

    let report = run(&scene).await;

    assert_eq!(report.pending(), 1, "the victim stays pending");
    assert!(
        scene
            .profile
            .contact_crypto(&victim.id())
            .unwrap()
            .is_none()
    );
    assert!(
        !scene.profile.list_fetched_for_a_test(&device),
        "a list the rules refused recorded nothing"
    );
}
