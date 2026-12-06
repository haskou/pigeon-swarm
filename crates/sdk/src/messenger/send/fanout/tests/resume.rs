// SPDX-License-Identifier: AGPL-3.0-only
//! A run that does not complete: what stays pending, and what the next run
//! sends and what it does not repeat.

use pigeon_core::registration::FIRST_VERSION;
use pigeon_proto::mailbox_v1::ErrorCode;

use super::{SEED_B, SEED_C, Scene, mesh::Answer, run};

#[tokio::test]
async fn a_restart_after_a_dropped_request_resumes_with_the_device_it_did_not_reach() {
    let mut scene = Scene::new(&[(SEED_B, 2)]);
    let correspondent = &scene.correspondents[0];
    let (first, second) = (correspondent.mailbox(1), correspondent.mailbox(2));
    scene.mesh.answer_puts_into(second, [Answer::Dropped]);

    let stopped = run(&scene).await;

    assert_eq!(stopped.sent(), 1);
    assert_eq!(stopped.pending(), 1);
    assert_eq!(scene.mesh.stored_in(first).len(), 1);
    assert_eq!(
        scene.mesh.put_attempts(second),
        1,
        "the request that was dropped"
    );
    scene.restart();

    let resumed = run(&scene).await;

    assert_eq!(resumed.sent(), 1);
    assert_eq!(resumed.completed(), 1);
    assert_eq!(
        scene.mesh.put_attempts(first),
        1,
        "the first device is not sent again"
    );
    assert_eq!(scene.mesh.stored_in(second).len(), 1);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 0);
}

#[tokio::test]
async fn a_dropped_request_ends_the_run_and_leaves_the_rest_pending() {
    let scene = Scene::new(&[(SEED_B, 1), (SEED_C, 1)]);
    let (b, c) = (&scene.correspondents[0], &scene.correspondents[1]);
    let first_account = if b.bytes() < c.bytes() { b } else { c };
    scene
        .mesh
        .answer_puts_into(first_account.mailbox(1), [Answer::Dropped]);

    let report = run(&scene).await;

    assert_eq!(report.sent(), 0);
    assert_eq!(
        report.pending(),
        2,
        "the account that was reached and the one after it"
    );
    assert_eq!(
        scene.mesh.all_put_attempts(),
        1,
        "the run ended at the dropped request"
    );
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 2);
}

#[tokio::test]
async fn a_put_a_node_refuses_keeps_that_device_pending_and_the_run_goes_on() {
    let scene = Scene::new(&[(SEED_B, 2)]);
    let correspondent = &scene.correspondents[0];
    let (first, second) = (correspondent.mailbox(1), correspondent.mailbox(2));
    scene
        .mesh
        .answer_puts_into(first, [Answer::Refused(ErrorCode::QuotaExceeded)]);

    let report = run(&scene).await;

    assert_eq!(report.sent(), 1);
    assert_eq!(report.pending(), 1);
    assert_eq!(scene.mesh.stored_in(first).len(), 0);
    assert_eq!(scene.mesh.stored_in(second).len(), 1);
    let kept = scene.profile.pending_fanouts().unwrap().records.remove(0);
    assert!(!kept.is_done(&correspondent.key(1).device_address_hash(), &scene.network));
    assert!(kept.is_done(&correspondent.key(2).device_address_hash(), &scene.network));

    // The next run sends the refused device only.
    let next = run(&scene).await;
    assert_eq!(next.sent(), 1);
    assert_eq!(scene.mesh.put_attempts(second), 1);
    assert_eq!(scene.mesh.stored_in(first).len(), 1);
}

#[tokio::test]
async fn a_denied_carried_grant_falls_to_the_intro_queue_and_is_done() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    let correspondent = &scene.correspondents[0];
    scene.mesh.answer_puts_into(
        correspondent.mailbox(1),
        [Answer::Refused(ErrorCode::Denied)],
    );

    let report = run(&scene).await;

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
    let correspondent = &scene.correspondents[0];
    scene.mesh.answer_puts_into(
        correspondent.mailbox(1),
        [Answer::Refused(ErrorCode::Denied)],
    );
    scene
        .mesh
        .answer_intros([Answer::Refused(ErrorCode::Denied)]);

    let report = run(&scene).await;

    assert_eq!(report.sent(), 0);
    assert_eq!(report.pending(), 1);
    assert_eq!(scene.profile.pending_fanouts().unwrap().records.len(), 1);
}

/// The fan-out reads the intro path by its own rules: an intro request no node
/// answers ends the run, as a dropped `Put` does. Kills: a fan-out that reads
/// the failure as a refusal and goes on with the next device.
#[tokio::test]
async fn an_intro_request_that_is_dropped_ends_the_run_and_leaves_the_rest_pending() {
    let scene = Scene::new(&[(SEED_B, 2)]);
    let correspondent = &scene.correspondents[0];
    scene.mesh.answer_puts_into(
        correspondent.mailbox(1),
        [Answer::Refused(ErrorCode::Denied)],
    );
    scene.mesh.answer_intros([Answer::Dropped]);

    let report = run(&scene).await;

    assert_eq!(report.sent(), 0);
    assert_eq!(report.pending(), 1);
    assert_eq!(scene.mesh.all_put_attempts(), 1, "the run ended there");
    assert_eq!(scene.mesh.intro_attempts(), 1);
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
    scene
        .mesh
        .answer_puts_into(higher.mailbox(1), [Answer::Dropped]);

    let report = run(&scene).await;

    assert_eq!(report.completed(), 1, "the lower account was served");
    assert_eq!(
        report.pending(),
        1,
        "only the account the run stopped at is counted, not the one before it"
    );
    assert_eq!(scene.mesh.stored_in(lower.mailbox(1)).len(), 1);
    assert_eq!(scene.mesh.stored_in(higher.mailbox(1)).len(), 0);
    let left = scene.profile.pending_fanouts().unwrap().records;
    assert_eq!(left.len(), 1);
    assert_eq!(*left[0].account(), higher.bytes());
}

#[tokio::test]
async fn a_device_the_list_revokes_between_two_runs_is_dropped_from_the_done_entries() {
    let scene = Scene::new(&[(SEED_B, 3)]);
    let correspondent = &scene.correspondents[0];
    let quota = || [Answer::Refused(ErrorCode::QuotaExceeded)];
    scene
        .mesh
        .answer_puts_into(correspondent.mailbox(1), quota());
    scene
        .mesh
        .answer_puts_into(correspondent.mailbox(3), quota());

    let first = run(&scene).await;

    assert_eq!(first.sent(), 1, "only device 2 took the message");
    let marked = scene.profile.pending_fanouts().unwrap().records.remove(0);
    assert!(marked.is_done(&correspondent.key(2).device_address_hash(), &scene.network));

    let mut devices = Scene::devices_of(correspondent);
    devices.revoke(&correspondent.key(2)).unwrap();
    scene.serve_list(correspondent, FIRST_VERSION + 1, &devices);
    scene
        .mesh
        .answer_puts_into(correspondent.mailbox(3), quota());

    let second = run(&scene).await;

    assert_eq!(second.sent(), 1, "device 1 is sent now");
    let kept = scene.profile.pending_fanouts().unwrap().records.remove(0);
    assert!(kept.is_done(&correspondent.key(1).device_address_hash(), &scene.network));
    assert!(
        !kept.is_done(&correspondent.key(2).device_address_hash(), &scene.network),
        "the revoked device is no longer marked done"
    );
    assert!(!kept.is_done(&correspondent.key(3).device_address_hash(), &scene.network));
}
