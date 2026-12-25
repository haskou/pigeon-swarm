// SPDX-License-Identifier: AGPL-3.0-only
//! In what order, at which node and how often the contacts are asked for after a change of the
//! grant (ADR 0021 section 2.15), and what the program shows meanwhile: a node that has no tickets
//! left rests until the wait is over, nobody loses the turn to somebody else, and a contact is told
//! at the node of its own card.

use std::time::Duration;

use pigeon_proto::directory::RecordKind;

use super::{
    AFTER_EVERY_DEADLINE, SEED_B, SEED_C, due_scene,
    mesh::Mesh,
    pacing::{run_on, shown, ticks},
    scene::{Correspondent, Scene, two_node_roles},
    telling::{SEED_D, contacts_at, network},
};
use crate::{
    error::IntroSendError,
    messenger::{Messenger, PendingStep, RoundOutcome},
    registration::RotationRetryCause,
    test_profile_net::address,
};

const ONE_MINUTE: Duration = Duration::from_mins(1);
const TICKS_OF_TWO_HOURS: usize = 720;
/// The longest wait of a registration.
const TICKS_OF_16_MINUTES: usize = 96;
/// The accounts a node refuses one after another before it rests.
const IN_A_ROW: usize = 3;

/// A due round and four contacts, more than a node refuses in a row before it rests.
fn four_contacts() -> Scene {
    let seeds = [
        SEED_B,
        SEED_C,
        SEED_D,
        pigeon_crypto::mothers::provisioning_e(),
    ];
    let mut scene = Scene::new(b"public", &seeds.map(|seed| (seed, 1)));
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

/// The node gives no ticket for the next `count` messages.
fn refuse(mesh: &Mesh, count: usize) {
    mesh.answer_intros(vec![Err(IntroSendError::TicketRefused); count]);
}

/// The accounts of `scene` in the order a run takes them.
fn in_order(scene: &Scene) -> Vec<[u8; 32]> {
    let mut accounts: Vec<_> = scene
        .correspondents
        .iter()
        .map(Correspondent::bytes)
        .collect();
    accounts.sort_unstable();
    accounts
}

async fn open_the_inbox(scene: &Scene, messenger: &Messenger<'_, Mesh>) {
    messenger
        .publish_inbox(&network(scene), &two_node_roles())
        .await
        .unwrap();
}

/// The contact got a text and never wrote back, so no grant of it is held, and its card names a
/// node that is not one of this device.
#[tokio::test]
async fn a_contact_at_another_node_is_told_of_a_revoke_rotation() {
    let mut scene = Scene::new(b"public", &[]);
    let contact = scene.correspondent(SEED_B, 1, &[b"public".to_vec()]);
    let account = contact.bytes();
    scene.correspondents.push(contact);
    let other_node = [address(7)];
    let contact = contacts_at(&scene, &[&other_node])[0];
    scene
        .profile
        .plant_left_over_session_for_a_test(&contact.id(), &contact.key(1));
    scene.mesh.hide(account);
    for (kind, record) in [
        (RecordKind::IdentityDoc, &contact.identity_doc),
        (RecordKind::DeviceList, &contact.device_list),
    ] {
        scene
            .mesh
            .serve_record_at(&other_node[0], account, kind, record.clone());
    }
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);

    scene.run().await.unwrap();

    assert_eq!(scene.told(), vec![(account, 1)]);
    assert_eq!(scene.mesh.intro_addresses(), other_node);
}

/// A node gives this device a few tickets at a time.
#[tokio::test]
async fn the_twenty_first_device_is_told_when_tickets_return() {
    const TICKETS: usize = 20;
    let mut scene = Scene::new(b"public", &[(SEED_B, 21)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let mut answers = vec![Ok(()); TICKETS];
    answers.push(Err(IntroSendError::TicketRefused));
    scene.mesh.answer_intros(answers);
    let messenger = scene.messenger();

    run_on(&scene, &messenger).await.unwrap();
    assert_eq!(scene.told().len(), TICKETS);
    ticks(&scene, &messenger, 5).await;
    assert_eq!(scene.told().len(), TICKETS, "not before the wait is over");
    ticks(&scene, &messenger, 1).await;

    let account = scene.correspondents[0].bytes();
    let devices: Vec<_> = (1..=21).map(|device| (account, device)).collect();
    assert_eq!(scene.told(), devices, "each one once");
}

#[tokio::test]
async fn a_node_that_refuses_three_accounts_in_a_row_rests_and_the_next_run_goes_on_after_them() {
    let scene = four_contacts();
    refuse(&scene.mesh, IN_A_ROW);
    let messenger = scene.messenger();

    run_on(&scene, &messenger).await.unwrap();

    let accounts = in_order(&scene);
    assert_eq!(scene.mesh.intro_attempts(), IN_A_ROW);
    assert_eq!(scene.mesh.asks_about(accounts[3]), 0, "the node rests");

    ticks(&scene, &messenger, 6).await;

    let order = [3, 0, 1, 2].map(|index: usize| (accounts[index], 1));
    assert_eq!(scene.mesh.intro_recipients(), order);
}

/// The other two contacts are refused as well, but never three in a row.
#[tokio::test]
async fn a_node_that_takes_a_message_between_two_refusals_does_not_rest() {
    let scene = four_contacts();
    let no_ticket = || Err(IntroSendError::TicketRefused);
    let answers = [no_ticket(), no_ticket(), Ok(()), no_ticket()];
    scene.mesh.answer_intros(answers);

    scene.run().await.unwrap();

    assert_eq!(scene.mesh.intro_attempts(), 4);
    assert_eq!(scene.told(), vec![(in_order(&scene)[2], 1)]);
}

#[tokio::test]
async fn an_open_beside_a_waiting_fan_out_asks_nobody() {
    let scene = due_scene();
    refuse(&scene.mesh, 1);
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await.unwrap();
    let account = scene.correspondents[0].bytes();
    let asked = scene.mesh.asks_about(account);

    open_the_inbox(&scene, &messenger).await;

    assert_eq!(scene.mesh.intro_attempts(), 1);
    assert_eq!(scene.mesh.asks_about(account), asked);
    scene.advance(ONE_MINUTE);
    open_the_inbox(&scene, &messenger).await;
    assert_eq!(scene.told(), vec![(account, 1)], "the wait is over");
}

/// No grant can be named before the node took the new key, so nobody could be told and no wait may
/// start.
#[tokio::test]
async fn a_node_that_was_down_for_hours_delays_the_telling_by_no_further_wait() {
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();
    let waits = RoundOutcome::Pending(PendingStep::Registration);
    let down = ticks(&scene, &messenger, TICKS_OF_TWO_HOURS).await;
    assert_eq!(down, vec![waits; TICKS_OF_TWO_HOURS]);
    assert_eq!(scene.told(), Vec::new());
    scene.mesh.bring_class_u_up();

    for _tick in 0..TICKS_OF_16_MINUTES {
        if ticks(&scene, &messenger, 1).await != [waits] {
            break;
        }
    }

    assert_eq!(scene.told(), vec![(scene.correspondents[0].bytes(), 1)]);
}

/// Two of the four are refused again after the wait; nobody is left who was not asked for.
#[tokio::test]
async fn the_status_names_contacts_not_told_until_each_had_its_turn() {
    let scene = four_contacts();
    refuse(&scene.mesh, IN_A_ROW);
    let messenger = scene.messenger();

    run_on(&scene, &messenger).await.unwrap();

    assert_eq!(scene.told(), Vec::new());
    let waits = vec![(RotationRetryCause::GrantMessages, 1)];
    assert_eq!(shown(&messenger), waits, "one had no turn");
    ticks(&scene, &messenger, 5).await;
    assert_eq!(shown(&messenger), waits, "until the wait is over");

    refuse(&scene.mesh, IN_A_ROW);
    ticks(&scene, &messenger, 1).await;

    assert_eq!(scene.told(), Vec::new());
    assert_eq!(scene.armed_contacts().len(), 4, "all are still to be told");
    assert_eq!(shown(&messenger), Vec::new());
}
