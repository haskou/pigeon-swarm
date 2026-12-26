// SPDX-License-Identifier: AGPL-3.0-only
//! Who is told of a new grant of the own mailbox (ADR 0021 section 2.15): the accepted
//! correspondents that may hold the old one, written down in the transaction that changes it, with
//! every active device of theirs. Somebody the user only added is asked about nowhere.

use pigeon_proto::directory::RecordKind;
use pigeon_store::error::StoreError;

use super::{
    AFTER_EVERY_DEADLINE, Run, SEED_B, SEED_C,
    node_move::relay_of_own_node,
    outcomes,
    pacing::{run_on, ticks},
    scene::{Correspondent, OWN_NODE, Scene, two_node_roles},
    telling::{
        SEED_D, force_a_rotation, network, open_with_a_forced_rotation, own_account, scene_with,
        sorted, told,
    },
};
use crate::{
    error::IntroSendError,
    identifiers::AccountId as SdkAccountId,
    mailbox_vault::{ProvenNode, RegisteredAt as _, RegisteringVault as _},
    messenger::{Delivery, PendingStep, RoundOutcome},
    profile::{rotation_fault, tests::log_capture::Capture},
    test_support::seed::hex,
};

const NOBODY: Vec<[u8; 32]> = Vec::new();

/// A contact that was only added: one accepted correspondent of `devices` devices with no trace.
fn only_added(scene: &Scene, seed: &'static [u8; 64], devices: u8) -> Correspondent {
    let contact = scene.correspondent(seed, devices, &[b"public".to_vec()]);
    scene.befriend(&contact);
    contact
}

/// This device has a session with device 1 of `contact`.
fn leave_a_session(scene: &Scene, contact: &Correspondent) {
    scene
        .profile
        .plant_left_over_session_for_a_test(&contact.id(), &contact.key(1));
}

/// A round is due in `scene`.
fn make_a_round_due(scene: &mut Scene) {
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
}

/// One run of a round whose node cannot be reached, so that nobody is told and what the round wrote
/// down stays as it wrote it.
async fn run_with_no_own_node(scene: &Scene) -> Run {
    scene.mesh.take_class_u_down();
    let run = scene.run().await;
    scene.mesh.bring_class_u_up();
    run
}

#[tokio::test]
async fn a_round_arms_every_contact_with_a_session_or_a_held_grant_in_its_own_transaction() {
    let mut scene = Scene::new(b"public", &[]);
    let with_a_session = only_added(&scene, SEED_B, 1);
    leave_a_session(&scene, &with_a_session);
    let with_a_grant = only_added(&scene, SEED_C, 1);
    scene.hold_a_grant_of(&with_a_grant);
    let _without_a_trace = only_added(&scene, SEED_D, 1);
    make_a_round_due(&mut scene);

    let failed = {
        let _fault = rotation_fault::set(|| Err(StoreError::BackendFault(None)));
        run_with_no_own_node(&scene).await
    };

    assert!(failed.is_err());
    assert_eq!(scene.mailbox().registration_version(), 1);
    assert_eq!(scene.armed(), NOBODY);

    let run = run_with_no_own_node(&scene).await;

    let waits = RoundOutcome::Pending(PendingStep::Registration);
    assert_eq!(outcomes(&run), vec![waits]);
    assert_eq!(scene.mailbox().registration_version(), 2);
    let expected = [with_a_session.id(), with_a_grant.id(), own_account(&scene)];
    assert_eq!(scene.armed(), sorted(&expected));
}

#[test]
fn a_forced_rotation_arms_every_contact_that_may_hold_the_old_grant() {
    let scene = scene_with(&[SEED_B]);
    let _without_a_trace = only_added(&scene, SEED_C, 1);
    let stranger = scene.correspondent(SEED_D, 1, &[b"public".to_vec()]);
    scene.acquaint(&stranger);
    leave_a_session(&scene, &stranger);
    assert_eq!(scene.armed(), NOBODY);

    force_a_rotation(&scene);

    let contact = scene.correspondents[0].id();
    assert_eq!(scene.armed(), sorted(&[contact, own_account(&scene)]));
}

#[test]
fn another_address_of_the_node_arms_every_contact_that_may_hold_the_old_grant() {
    let scene = scene_with(&[SEED_B]);
    let _without_a_trace = only_added(&scene, SEED_C, 1);
    let mailbox = scene.mailbox();
    scene.profile.mark_at(&mailbox, OWN_NODE).unwrap();
    assert_eq!(scene.armed(), NOBODY);

    let moved = ProvenNode::for_tests(&relay_of_own_node()).unwrap();
    let used = scene.profile.use_for_tests(mailbox.network().as_bytes());
    let vault = scene.profile.mailboxes_in(&used);
    vault.move_registered(&mailbox, &moved).unwrap();

    let contact = scene.correspondents[0].id();
    assert_eq!(scene.armed(), sorted(&[contact, own_account(&scene)]));
}

/// The one who is still to be told of an earlier change is told of this one, whatever became of the
/// session and the grant.
#[test]
fn a_contact_that_is_still_to_be_told_is_armed_again() {
    let scene = scene_with(&[]);
    let contact = only_added(&scene, SEED_B, 1);
    scene.profile.plant_fanout(&contact.bytes()).unwrap();

    force_a_rotation(&scene);

    let expected = sorted(&[contact.id(), own_account(&scene)]);
    assert_eq!(scene.armed(), expected);
}

#[test]
fn a_contact_deleted_before_the_rotation_is_not_armed() {
    let scene = scene_with(&[SEED_B, SEED_C]);
    let [kept, deleted] =
        [&scene.correspondents[0], &scene.correspondents[1]].map(Correspondent::id);
    scene.profile.delete_contact(&deleted).unwrap();

    force_a_rotation(&scene);

    assert_eq!(scene.armed(), sorted(&[kept, own_account(&scene)]));
}

/// Nothing says who of the account was told, so all of it is told again.
#[test]
fn a_damaged_record_of_who_was_told_is_replaced_by_the_rotation() {
    let scene = scene_with(&[]);
    let contact = only_added(&scene, SEED_B, 1);
    let account = contact.bytes();
    scene
        .profile
        .plant_damaged_fanout(&account, &[0xFF, 1, 2])
        .unwrap();

    force_a_rotation(&scene);

    let pending = scene.profile.pending_fanouts().unwrap();
    assert_eq!(pending.malformed, 0);
    let expected = sorted(&[contact.id(), own_account(&scene)]);
    assert_eq!(scene.armed(), expected);
}

/// The log says how many contacts could not be written down, and says nothing when there is none.
#[test]
fn a_contact_with_a_damaged_record_is_counted_in_the_log_and_stops_no_rotation() {
    const PASSED_OVER: &str = "contacts with a damaged record are not told";
    let capture = Capture::install();
    let whole = scene_with(&[]);
    leave_a_session(&whole, &only_added(&whole, SEED_B, 1));
    force_a_rotation(&whole);
    assert!(!capture.text().contains(PASSED_OVER), "none is damaged");

    let scene = scene_with(&[]);
    let kept = only_added(&scene, SEED_B, 1);
    let damaged = only_added(&scene, SEED_C, 1);
    for contact in [&kept, &damaged] {
        leave_a_session(&scene, contact);
    }
    scene
        .profile
        .damage_correspondent_record_for_tests(&damaged.id());

    force_a_rotation(&scene);

    let log = capture.text();
    let said: Vec<&str> = log
        .lines()
        .filter(|line| line.contains(PASSED_OVER))
        .collect();
    assert_eq!(said.len(), 1, "one line for all of them");
    assert!(said[0].contains("count=1 "), "how many: {}", said[0]);
    assert_eq!(
        scene.armed(),
        sorted(&[kept.id(), own_account(&scene)]),
        "the others are to be told"
    );
}

#[tokio::test]
async fn the_open_that_forced_the_rotation_tells_nobody_who_was_only_added() {
    let scene = scene_with(&[SEED_B]);
    let silent = only_added(&scene, SEED_C, 1);

    open_with_a_forced_rotation(&scene, &scene.messenger()).await;

    assert_eq!(told(&scene, &scene.correspondents[0]), 1);
    assert_eq!(told(&scene, &silent), 0);
    assert_eq!(scene.mesh.asks_about(silent.bytes()), 0);
    assert_eq!(scene.armed(), NOBODY);
}

#[tokio::test]
async fn a_round_tells_nobody_who_was_only_added() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    let silent = only_added(&scene, SEED_C, 2);
    make_a_round_due(&mut scene);

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    let asked = scene.mesh.accounts_asked_about();
    assert!(!asked.contains(&silent.bytes()), "no record and no bundle");
    let contact = scene.correspondents[0].bytes();
    assert_eq!(scene.told(), vec![(contact, 1)]);
    assert_eq!(
        scene.mesh.intro_attempts(),
        1,
        "no message for anybody else"
    );
}

/// Its first text left a session here, and it never wrote back.
#[tokio::test]
async fn a_contact_we_wrote_to_whose_grant_is_not_held_is_told() {
    let mut scene = Scene::new(b"public", &[]);
    let contact = only_added(&scene, SEED_B, 1);
    scene.revoke_a_sibling();
    let messenger = scene.messenger();
    let roles = two_node_roles();
    let mut receiver = messenger
        .publish_inbox(&network(&scene), &roles)
        .await
        .unwrap();
    let target = messenger
        .target_of_contact(&SdkAccountId::from_crypto(contact.id()), &roles)
        .unwrap();
    let sent = messenger
        .send(&mut receiver, &target, &network(&scene), b"hello")
        .await
        .unwrap();
    assert!(
        matches!(sent.devices(), [(_, Delivery::Intro)]),
        "{:?}",
        sent.devices()
    );
    assert!(
        !scene
            .profile
            .holds_a_grant_or_unreadable_name_of(&contact.bytes())
            .unwrap()
    );
    scene.advance(AFTER_EVERY_DEADLINE);

    let run = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(told(&scene, &contact), 2, "the text, then the new grant");
}

#[tokio::test]
async fn every_active_device_of_a_told_account_gets_the_message() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 3)]);
    make_a_round_due(&mut scene);

    scene.run().await.unwrap();

    let contact = scene.correspondents[0].bytes();
    let devices = [1, 2, 3].map(|device| (contact, device));
    assert_eq!(scene.told(), devices, "the grant held is of device 1 only");
}

/// Learning the list deletes the session and the grant of the removed device, which were the only
/// ones held of the account.
#[tokio::test]
async fn a_contact_whose_only_known_device_is_removed_during_the_run_is_still_told_at_the_next_wait()
 {
    let mut scene = Scene::new(b"public", &[]);
    let contact = scene.correspondent(SEED_B, 2, &[b"public".to_vec()]);
    let first_list = (&*contact.identity_doc, &*contact.list_of(1, &[1]));
    scene
        .profile
        .add_contact_from_answers(&contact.id(), &[first_list])
        .unwrap();
    scene.hold_a_grant_of(&contact);
    make_a_round_due(&mut scene);
    let account = contact.bytes();
    let list = contact.list_revoking(2, 1);
    scene
        .mesh
        .serve_record(account, RecordKind::DeviceList, list);
    let no_ticket = Err::<(), _>(IntroSendError::TicketRefused);
    scene.mesh.answer_intros([no_ticket]);
    let messenger = scene.messenger();

    run_on(&scene, &messenger).await.unwrap();

    assert!(
        !scene
            .profile
            .holds_a_grant_or_unreadable_name_of(&account)
            .unwrap()
    );
    assert_eq!(
        (scene.told(), scene.armed_contacts()),
        (Vec::new(), vec![account])
    );
    ticks(&scene, &messenger, 6).await;
    assert_eq!(scene.told(), vec![(account, 2)]);
}

/// Writes a row under a name of a grant of `account` that does not read.
fn plant_an_unreadable_grant_name(scene: &Scene, account: &[u8; 32]) {
    let account = hex(account);
    let name = format!("grant.v1.{account}.zz");
    scene.profile.plant_grant_row(&name, &[1]);
}

#[tokio::test]
async fn a_grant_name_that_does_not_read_arms_the_account_and_stops_no_rotation() {
    let mut scene = Scene::new(b"public", &[]);
    let contact = only_added(&scene, SEED_B, 1);
    plant_an_unreadable_grant_name(&scene, &contact.bytes());
    make_a_round_due(&mut scene);

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.told(), vec![(contact.bytes(), 1)]);
}

/// The grant of this device went to the new device by the linking of the contact, and learning the
/// removal deleted what was held of the old one.
#[tokio::test]
async fn a_contact_that_replaced_its_only_device_is_told_on_the_new_one() {
    let scene = scene_with(&[]);
    let contact = scene.correspondent(SEED_B, 2, &[b"public".to_vec()]);
    let account = contact.bytes();
    let first_list = (&*contact.identity_doc, &*contact.list_of(1, &[1]));
    scene
        .profile
        .add_contact_from_answers(&contact.id(), &[first_list])
        .unwrap();
    leave_a_session(&scene, &contact);
    let list = contact.list_revoking(2, 1);
    scene
        .profile
        .accept_contact_crypto(&contact.id(), &contact.identity_doc, &list)
        .unwrap();
    scene
        .mesh
        .serve_record(account, RecordKind::DeviceList, list);

    open_with_a_forced_rotation(&scene, &scene.messenger()).await;

    assert_eq!(scene.told(), vec![(account, 2)]);
}
