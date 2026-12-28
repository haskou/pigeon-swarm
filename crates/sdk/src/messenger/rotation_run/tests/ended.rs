// SPDX-License-Identifier: AGPL-3.0-only
//! The use of a network ends while the contacts and the other devices are told of a changed grant
//! (ADR 0021 section 2.6.2, "The end of the use of a network"): the call that is out is the last
//! one, so no list, document or bundle is asked for and no one-time prekey is spent after it.

use std::sync::{Arc, Mutex};

use pigeon_proto::directory::{DirectoryResponse, ErrorCode, RecordKind};

use super::{
    SEED_B, due_scene,
    pacing::run_on,
    scene::{Scene, two_node_roles},
    telling::{contacts_at, network, scene_with},
};
use crate::{
    error::SdkError,
    faulty::{Connection, FaultPlan, Faulty, Op, Rule},
    messenger::Messenger,
    test_profile_net::address,
};

const CONNECT: Op = Op::Connect(Connection::Directory);
const DOCUMENT: Op = Op::FetchRecord(RecordKind::IdentityDoc);
const LIST: Op = Op::FetchRecord(RecordKind::DeviceList);

/// How often the nodes were asked for each thing that a run can ask for.
fn asked(plan: &FaultPlan) -> [u32; 6] {
    let message = Op::Connect(Connection::Outbound);
    [
        CONNECT,
        DOCUMENT,
        LIST,
        Op::FetchBundle,
        message,
        Op::SendIntro,
    ]
    .map(|op| plan.calls(op))
}

/// Tells `account` in `scene` while the use of the network ends at call `number` of `op`,
/// which is answered with `refusal` or as the node answers: asserts that no node was asked for
/// anything after it, and that no other error is the answer of the run. Returns whether the end is
/// its error: when it shows first in the grant, which is gone, the run ends as with a changed grant.
async fn assert_nothing_follows_the_end(
    scene: &Scene,
    account: &[u8; 32],
    (op, number): (Op, u32),
    refusal: Option<DirectoryResponse>,
) -> bool {
    crate::profile::test_mailboxes::register_at_the_test_node(&scene.profile, &scene.network);
    scene.profile.plant_fanout(account).unwrap();
    let plan = FaultPlan::default();
    let (other_handle, ended_network) = (Mutex::new(scene.second_handle()), network(scene));
    let at_the_end = Arc::new(Mutex::new(None));
    let (seen, noted) = (plan.clone(), Arc::clone(&at_the_end));
    let ends = Rule::on(op).call(number).runs(Arc::new(move || {
        let other_handle = other_handle.lock().unwrap();
        other_handle.end_network(&ended_network, false).unwrap();
        *noted.lock().unwrap() = Some(asked(&seen));
    }));
    let answers = refusal.map(|refusal| Rule::on(op).call(number).answers(refusal));
    plan.begin([ends].into_iter().chain(answers));
    let connector = Faulty::new(scene.mesh.clone(), plan.clone());
    let clock = Arc::new(scene.clock.clone());
    let messenger = Messenger::new(connector, &scene.profile, clock).unwrap();

    let run = messenger
        .fan_out_grants(&network(scene), &two_node_roles())
        .await;

    let context = format!("{op:?} {number}");
    let at_the_end = at_the_end.lock().unwrap().expect("the use ended");
    assert_eq!(asked(&plan), at_the_end, "{context}");
    let refused = run.err();
    if let Some(error) = &refused {
        assert_eq!(error, &SdkError::NetworkNotInUse, "{context}");
    }
    refused.is_some()
}

#[tokio::test]
async fn a_held_contact_is_asked_for_nothing_after_the_end() {
    // The list of the contact, then the message: its document, its list and its bundle.
    for step in [
        (CONNECT, 1),
        (LIST, 1),
        (CONNECT, 2),
        (DOCUMENT, 1),
        (LIST, 2),
        (Op::FetchBundle, 1),
    ] {
        let scene = scene_with(&[SEED_B]);
        let contact = scene.correspondents[0].bytes();

        assert_nothing_follows_the_end(&scene, &contact, step, None).await;
    }
}

/// The end is not an answer of the node, after which the next node of the card would be asked.
#[tokio::test]
async fn the_next_node_of_a_contact_is_asked_for_nothing_after_the_end() {
    let nodes = [address(7), address(8)];
    let held = scene_with(&[SEED_B]);
    let contact = contacts_at(&held, &[&nodes])[0].bytes();
    let not_found = || Some(DirectoryResponse::error(ErrorCode::NotFound));

    let is_refused = assert_nothing_follows_the_end(&held, &contact, (LIST, 1), not_found()).await;

    assert!(is_refused, "the connection to the next node is refused");
}

#[tokio::test]
async fn an_account_that_is_no_contact_yet_is_asked_for_nothing_after_the_end() {
    for step in [(CONNECT, 1), (DOCUMENT, 1), (LIST, 1)] {
        let scene = scene_with(&[]);
        let carried = scene.correspondent(SEED_B, 1, &[b"public".to_vec()]);
        let correspondent = scene.profile.add_correspondent_crypto(&carried.id());
        correspondent.unwrap();

        let is_refused = assert_nothing_follows_the_end(&scene, &carried.bytes(), step, None).await;

        // The list is the last answer: after it the end shows first in the grant.
        assert_eq!(is_refused, step.0 != LIST, "{step:?}");
    }
}

#[tokio::test]
async fn another_device_of_the_account_is_asked_for_nothing_after_the_end() {
    for step in [(CONNECT, 1), (LIST, 1), (Op::FetchBundle, 1)] {
        let mut scene = Scene::new(b"public", &[]);
        let sibling = scene.list_a_reachable_sibling();
        let own = *scene.account.account_id().unwrap().as_bytes();
        let prekeys = scene.mesh.one_time_prekeys_left(own, sibling.id);

        let is_refused = assert_nothing_follows_the_end(&scene, &own, step, None).await;

        let spent = prekeys - scene.mesh.one_time_prekeys_left(own, sibling.id);
        let is_sealed = step.0 == Op::FetchBundle;
        assert_eq!(spent, usize::from(is_sealed), "{step:?}");
        assert!(is_refused || !is_sealed, "the write of the seal is refused");
    }
}

/// Whether the registration or the messages wait: nothing is tried again in that network, so no
/// wait is shown.
#[tokio::test]
async fn the_end_leaves_no_waiting_rotation_in_the_status() {
    for the_contacts_wait in [false, true] {
        let scene = due_scene();
        let messenger = scene.messenger();
        if the_contacts_wait {
            scene.mesh.take_directory_down();
        } else {
            scene.mesh.take_class_u_down();
        }
        run_on(&scene, &messenger).await.unwrap();
        assert_eq!(messenger.rotation_status().len(), 1, "one waits");

        // The revocation that made the round due has reached no node.
        messenger.end_network(&network(&scene), true).unwrap();

        assert_eq!(messenger.rotation_status(), Vec::new());
    }
}
