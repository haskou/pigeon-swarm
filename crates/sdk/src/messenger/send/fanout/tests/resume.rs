// SPDX-License-Identifier: AGPL-3.0-only
//! A run that does not complete: what stays pending, and what the next run
//! sends and what it does not repeat. The messages go to the intro queue of
//! each device, in the order of the accounts and of their devices, so the
//! answers of the node are scripted in that order; no carried grant is put.

use pigeon_core::registration::FIRST_VERSION;
use pigeon_proto::mailbox_v1::ErrorCode;

use super::{SEED_B, SEED_C, Scene, intros_to, mesh::Answer, run};

#[tokio::test]
async fn a_restart_after_a_dropped_request_resumes_with_the_device_it_did_not_reach() {
    let mut scene = Scene::new(&[(SEED_B, 2)]);
    scene.mesh.answer_intros([Answer::Stored, Answer::Dropped]);

    let stopped = run(&scene).await;

    let correspondent = &scene.correspondents[0];
    assert_eq!(stopped.sent(), 1);
    assert_eq!(stopped.pending(), 1);
    assert_eq!(intros_to(&scene, correspondent, 1), 1);
    assert_eq!(
        scene.mesh.intro_attempts(),
        2,
        "the second is the request that was dropped"
    );
    scene.restart();

    let resumed = run(&scene).await;

    let correspondent = &scene.correspondents[0];
    assert_eq!(resumed.sent(), 1);
    assert_eq!(resumed.completed(), 1);
    assert_eq!(
        intros_to(&scene, correspondent, 1),
        1,
        "the first device is not sent again"
    );
    assert_eq!(intros_to(&scene, correspondent, 2), 1);
    assert_eq!(scene.mesh.intro_attempts(), 3);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 0);
}

#[tokio::test]
async fn a_dropped_request_ends_the_run_and_leaves_the_rest_pending() {
    let scene = Scene::new(&[(SEED_B, 1), (SEED_C, 1)]);
    // The first account's device is asked first.
    scene.mesh.answer_intros([Answer::Dropped]);

    let report = run(&scene).await;

    assert_eq!(report.sent(), 0);
    assert_eq!(
        report.pending(),
        2,
        "the account that was reached and the one after it"
    );
    assert_eq!(
        scene.mesh.intro_attempts(),
        1,
        "the run ended at the dropped request"
    );
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 2);
}

#[tokio::test]
async fn an_intro_a_node_refuses_keeps_that_device_pending_and_the_run_goes_on() {
    let scene = Scene::new(&[(SEED_B, 2)]);
    let correspondent = &scene.correspondents[0];
    scene
        .mesh
        .answer_intros([Answer::Refused(ErrorCode::QuotaExceeded), Answer::Stored]);

    let report = run(&scene).await;

    assert_eq!(report.sent(), 1);
    assert_eq!(report.pending(), 1);
    assert_eq!(intros_to(&scene, correspondent, 1), 0);
    assert_eq!(intros_to(&scene, correspondent, 2), 1);
    let kept = scene.profile.pending_fanouts().unwrap().records.remove(0);
    assert!(!kept.is_done(&correspondent.key(1).device_address_hash(), &scene.network));
    assert!(kept.is_done(&correspondent.key(2).device_address_hash(), &scene.network));

    // The next run sends the refused device only.
    let next = run(&scene).await;
    assert_eq!(next.sent(), 1);
    assert_eq!(intros_to(&scene, correspondent, 2), 1);
    assert_eq!(intros_to(&scene, correspondent, 1), 1);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
}

#[tokio::test]
async fn a_carried_grant_is_never_put_and_the_intro_queue_takes_the_message() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    let correspondent = &scene.correspondents[0];

    let report = run(&scene).await;

    assert_eq!(
        scene.mesh.all_put_attempts(),
        0,
        "no node is shown the mailbox id of the carried grant"
    );
    let intros = scene.mesh.stored_intros();
    assert_eq!(intros.len(), 1);
    assert_eq!(intros[0].account, correspondent.bytes());
    assert_eq!(intros[0].device_id, 1);
    assert!(
        super::in_16_kib_bucket(&intros[0].blob),
        "an intro blob is at least the 16 KiB bucket"
    );
    assert_eq!(report.sent(), 1);
    assert_eq!(report.completed(), 1);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 0);
    assert!(
        scene.mesh.own_connections().is_empty(),
        "no read of the own mailbox"
    );
}

#[tokio::test]
async fn an_intro_queue_that_does_not_take_the_blob_leaves_the_device_pending() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    scene
        .mesh
        .answer_intros([Answer::Refused(ErrorCode::Denied)]);

    let report = run(&scene).await;

    assert_eq!(report.sent(), 0);
    assert_eq!(report.pending(), 1);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 1);
}

/// The fan-out reads the intro path by its own rules: an intro request no node
/// answers ends the run. Kills: a fan-out that reads the failure as a refusal
/// and goes on with the next device.
#[tokio::test]
async fn an_intro_request_that_is_dropped_ends_the_run_and_leaves_the_rest_pending() {
    let scene = Scene::new(&[(SEED_B, 2)]);
    scene.mesh.answer_intros([Answer::Dropped]);

    let report = run(&scene).await;

    assert_eq!(report.sent(), 0);
    assert_eq!(report.pending(), 1);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    assert_eq!(scene.mesh.intro_attempts(), 1, "the run ended there");
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 1);
}

#[tokio::test]
async fn a_dropped_request_at_the_higher_account_counts_only_the_accounts_not_yet_done_as_pending()
{
    let scene = Scene::new(&[(SEED_B, 1), (SEED_C, 1)]);
    let (b, c) = (&scene.correspondents[0], &scene.correspondents[1]);
    let (lower, higher) = if b.bytes() < c.bytes() {
        (b, c)
    } else {
        (c, b)
    };
    // The lower account is asked first, then the higher one.
    scene.mesh.answer_intros([Answer::Stored, Answer::Dropped]);

    let report = run(&scene).await;

    assert_eq!(report.completed(), 1, "the lower account was served");
    assert_eq!(
        report.pending(),
        1,
        "only the account the run stopped at is counted, not the one before it"
    );
    assert_eq!(intros_to(&scene, lower, 1), 1);
    assert_eq!(intros_to(&scene, higher, 1), 0);
    assert_eq!(scene.mesh.all_put_attempts(), 0);
    let left = scene.profile.pending_fanouts().unwrap().records;
    assert_eq!(left.len(), 1);
    assert_eq!(*left[0].account(), higher.bytes());
}

#[tokio::test]
async fn a_device_the_list_revokes_between_two_runs_is_dropped_from_the_done_entries() {
    let scene = Scene::new(&[(SEED_B, 3)]);
    let correspondent = &scene.correspondents[0];
    let quota = Answer::Refused(ErrorCode::QuotaExceeded);
    // Devices 1, 2 and 3, in that order.
    scene.mesh.answer_intros([quota, Answer::Stored, quota]);

    let first = run(&scene).await;

    assert_eq!(first.sent(), 1, "only device 2 took the message");
    let marked = scene.profile.pending_fanouts().unwrap().records.remove(0);
    assert!(marked.is_done(&correspondent.key(2).device_address_hash(), &scene.network));

    let mut devices = Scene::devices_of(correspondent);
    devices.revoke(&correspondent.key(2)).unwrap();
    scene.serve_list(correspondent, FIRST_VERSION + 1, &devices);
    // Device 1, then device 3; device 2 is revoked.
    scene.mesh.answer_intros([Answer::Stored, quota]);

    let second = run(&scene).await;

    assert_eq!(second.sent(), 1, "device 1 is sent now");
    let kept = scene.profile.pending_fanouts().unwrap().records.remove(0);
    assert!(kept.is_done(&correspondent.key(1).device_address_hash(), &scene.network));
    assert!(
        !kept.is_done(&correspondent.key(2).device_address_hash(), &scene.network),
        "the revoked device is no longer marked done"
    );
    assert!(!kept.is_done(&correspondent.key(3).device_address_hash(), &scene.network));
    assert_eq!(scene.mesh.all_put_attempts(), 0);
}
