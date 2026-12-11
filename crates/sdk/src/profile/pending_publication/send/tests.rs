// SPDX-License-Identifier: AGPL-3.0-only
//! The finish of a send: the stamp is the time of the clock, and a clock at or
//! before 1970 is refused at the finish (ADR 0027 section 2.4) with the kept
//! record left as it is. A real profile and real signed records; the node is a
//! script that takes the bundle and the batch.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_core::registration::custody::Ledger;
use pigeon_crypto::error::LocalProtectionError;
use pigeon_platform::clock::{Clock, ManualClock};
use pigeon_proto::directory::DirectoryResponse;
use pigeon_store::error::StoreError;

use super::super::{
    PendingPublication, RECORD_NAME,
    custody::{LEDGER_RECORD_NAME, StoredLedger},
    tests::publication,
};
use super::send_publication;
use crate::{
    directory::{DirectoryClient, PrekeyReceipt},
    error::{SdkError, StoreCause},
    new_device_draft::PublishKeysError,
    profile::{ProfileError, StoredRecord, devices::own_observation::tests::Scene},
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
        &scene.keys(),
        clock,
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

/// The custody ledger of the profile of `scene`, pruned to the held keys.
fn ledger(scene: &Scene) -> Ledger {
    let held = scene.profile.held_one_time_prekey_ids().unwrap();
    StoredLedger::read(&scene.profile.database, &held)
        .unwrap()
        .ledger
}

/// The node's answer to the batch confirms its entry in the custody ledger.
#[tokio::test]
async fn a_send_the_node_answers_confirms_the_batch_in_the_ledger() {
    let (scene, pending) = kept();
    let before = ledger(&scene);
    assert!(
        before.nodes()[0]
            .batches
            .iter()
            .all(|batch| !batch.confirmed)
    );

    send_on(&scene, pending, &ManualClock::at_unix_secs(SENT_AT))
        .await
        .unwrap();

    let after = ledger(&scene);
    assert_eq!(
        after.all_ids(),
        before.all_ids(),
        "the node holds both keys"
    );
    assert!(after.nodes()[0].batches.iter().all(|batch| batch.confirmed));
}

/// Kills: a finish that stamps 0 (the refusal of the time 0 dropped from
/// `publication_stamp_seconds`) or that drops the record on a clock it cannot read.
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

/// The answer a node gives to the batch of `pending`.
fn answered(pending: &PendingPublication) -> PrekeyReceipt {
    PrekeyReceipt {
        stored: u32::try_from(pending.batch.one_time_prekeys.len()).unwrap(),
        rejected: 0,
    }
}

/// A ledger that does not decode fails the confirmation typed, and is never
/// read as an empty one.
#[test]
fn a_damaged_ledger_fails_the_confirmation_typed() {
    let (scene, pending) = kept();
    scene
        .profile
        .database
        .put(LEDGER_RECORD_NAME, &[1, 0, 1])
        .unwrap();

    let outcome = scene.profile.confirm_published_batch(
        &pending.node_peer_id,
        &pending.batch,
        answered(&pending),
    );

    assert!(matches!(
        outcome,
        Err(ProfileError::StoredRecordMalformed(
            StoredRecord::CustodyLedger
        ))
    ));
}

/// A sealed set that does not open fails the confirmation with the store's own
/// error, and is not reported as a record that changed under the call.
#[test]
fn a_sealed_set_that_does_not_open_fails_the_confirmation_with_the_store_error() {
    let (scene, pending) = kept();
    scene
        .profile
        .database
        .replace_if(
            "prekeys.private.v1",
            &scene
                .profile
                .database
                .get("prekeys.private.v1")
                .unwrap()
                .unwrap(),
            b"not a sealed set",
        )
        .unwrap();

    let outcome = scene.profile.confirm_published_batch(
        &pending.node_peer_id,
        &pending.batch,
        answered(&pending),
    );

    assert!(
        matches!(
            outcome,
            Err(ProfileError::Store(StoreCause(StoreError::Protection(
                LocalProtectionError::FormatVersionUnknown
            ))))
        ),
        "{outcome:?}"
    );
}
