// SPDX-License-Identifier: AGPL-3.0-only
//! The finish of a send: the stamp is the time of the clock, and a clock at or
//! before 1970 is refused at the finish (ADR 0027 section 2.4) with the kept
//! record left as it is. A real profile and real signed records; the node is a
//! script that takes the bundle and the batch.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_net::directory::DirectoryResponse;
use pigeon_platform::clock::{Clock, ManualClock};

use super::super::{PendingPublication, RECORD_NAME, tests::publication};
use super::send_publication;
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    new_device_draft::PublishKeysError,
    profile::{ProfileError, devices::own_observation::tests::Scene},
    scripted::ScriptedNode,
};

/// The Unix time of a send that works (2026).
const SENT_AT: u64 = 1_790_000_000;

/// A scene whose profile kept a publication, and the publication.
fn kept() -> (Scene, PendingPublication) {
    let scene = Scene::new();
    scene.baseline();
    let (pending, private) = publication(&scene.profile);
    scene
        .profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();
    (scene, pending)
}

/// A node that takes the bundle and a batch of two keys.
fn taking_both() -> DirectoryClient<ScriptedNode> {
    DirectoryClient::new(ScriptedNode::answering(vec![
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::PublishPrekeys {
            stored: 2,
            rejected: 0,
        },
    ]))
}

/// The send of `pending` on `clock` to a node that takes it.
async fn send_on(
    scene: &Scene,
    pending: PendingPublication,
    clock: &dyn Clock,
) -> Result<super::Sent, PublishKeysError> {
    send_publication::<_, PublishKeysError>(
        &mut taking_both(),
        &scene.profile,
        (&scene.keys(), clock),
        pending,
    )
    .await
}

fn record(scene: &Scene) -> Option<Vec<u8>> {
    scene
        .profile
        .database
        .get(RECORD_NAME)
        .unwrap()
        .map(|bytes| bytes.to_vec())
}

/// The positive twin: the finish of a clock in 2026 takes the record away.
#[tokio::test]
async fn a_send_on_a_working_clock_finishes_and_removes_the_kept_record() {
    let (scene, pending) = kept();
    assert!(record(&scene).is_some());

    send_on(&scene, pending, &ManualClock::at_unix_secs(SENT_AT))
        .await
        .unwrap();

    assert_eq!(record(&scene), None);
}

/// Kills: a finish that stamps 0 (the refusal of the time 0 dropped from
/// `stamp_seconds`) or that drops the record on a clock it cannot read.
#[tokio::test]
async fn a_clock_at_1970_is_refused_at_the_finish_and_the_record_stays() {
    let (scene, pending) = kept();
    let before = record(&scene);

    let outcome = send_on(&scene, pending, &ManualClock::at_unix_secs(0)).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Sdk(SdkError::ClockUnusable))
    ));
    assert_eq!(record(&scene), before);
}

/// Kills: a clock before 1970 that reads as 0 or is taken for a time.
#[tokio::test]
async fn a_clock_before_1970_is_refused_at_the_finish_and_the_record_stays() {
    let (scene, pending) = kept();
    let before = record(&scene);
    let clock = ManualClock::at(UNIX_EPOCH - Duration::from_secs(1));

    let outcome = send_on(&scene, pending, &clock).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Sdk(SdkError::ClockUnusable))
    ));
    assert_eq!(record(&scene), before);
}
