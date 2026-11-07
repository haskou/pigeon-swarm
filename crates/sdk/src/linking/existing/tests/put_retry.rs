// SPDX-License-Identifier: AGPL-3.0-only
//! The retry of the provisioning's `PutIntro` after `QUOTA_EXCEEDED` (ADR 0025
//! R2; card PS-828, criterion 8), with a real existing device, real signed
//! bundles and a real sealed provisioning. Only the wire is scripted: the node
//! refuses the puts a test planted and moves the clock on by the wait that the
//! retry stands for.

use std::time::Duration;

use pigeon_platform::clock::SystemClock;
use pigeon_proto::mailbox_v1::ErrorCode;

use super::*;
use crate::linking::existing::put_retry::{MAX_PUT_ATTEMPTS, PUT_RETRY_INTERVAL};

/// The wait of the tests: the clock moves by the real interval when a refusal
/// is scripted, while the retry sleeps only this long.
const TEST_WAIT: Duration = Duration::from_millis(1);

/// A scene whose node refuses the next `refusals` puts as full and moves the
/// wall clock on by [`PUT_RETRY_INTERVAL`] at each of them.
fn full_queue(refusals: usize) -> Scene {
    full_queue_with_bundle_at(refusals, 0)
}

/// As [`full_queue`], with the bundle signed `offset_secs` after the clock.
fn full_queue_with_bundle_at(refusals: usize, offset_secs: i64) -> Scene {
    let mut scene = scene_with_bundle_at(&[b"public".to_vec()], offset_secs);
    scene.device.put_retry_interval = TEST_WAIT;
    scene.connector.refusal_clock = Some((Arc::clone(&scene.clock), PUT_RETRY_INTERVAL));
    scene.connector.refuse_puts(refusals);
    scene
}

fn quota_refusal() -> LinkingError {
    LinkingError::Transport(TransportError::Rejected(ErrorCode::QuotaExceeded))
}

#[test]
fn the_wait_before_a_retry_is_two_fetch_intervals() {
    assert_eq!(PUT_RETRY_INTERVAL, Duration::from_secs(20));
    assert_eq!(
        PUT_RETRY_INTERVAL,
        crate::linking::LISTING_FETCH_INTERVAL * 2
    );
}

#[tokio::test]
async fn a_put_refused_as_full_is_retried_with_the_same_sealed_bytes_and_a_new_ticket() {
    let mut scene = full_queue(2);

    let receipt = scene.send(vec![]).await.expect("stored on the third try");

    assert_eq!(receipt.grants_total, 0);
    let attempts = scene.connector.put_attempts();
    assert_eq!(attempts.len(), 3, "two refusals and the put that stored");
    assert_eq!(attempts[0], attempts[1]);
    assert_eq!(attempts[1], attempts[2]);
    assert_eq!(scene.connector.put_blobs(), vec![attempts[0].clone()]);
    assert_eq!(
        scene.connector.reserved(),
        3,
        "a ticket is spent by a refusal"
    );
}

#[tokio::test]
async fn the_blob_that_a_retry_stores_is_the_provisioning_the_new_device_opens() {
    let mut scene = full_queue(1);
    scene.send(vec![]).await.expect("stored");
    let blobs = scene.connector.put_blobs();
    let [blob] = blobs.as_slice() else {
        panic!("exactly one blob must be stored");
    };

    let bound = scene.new.receive(
        &scene.existing,
        blob,
        Arc::clone(&scene.clock) as Arc<dyn Clock>,
    );

    assert_eq!(
        parse_payload(payload_of(bound.frame()))
            .expect("payload")
            .nonce(),
        &NONCE
    );
}

#[tokio::test]
async fn a_put_refused_for_another_reason_is_not_retried() {
    let mut scene = full_queue(0);
    // One refusal for another reason, then room: a retry would store.
    scene
        .connector
        .refuse_puts_with(vec![TransportError::Rejected(ErrorCode::Denied)]);

    let outcome = scene.send(vec![]).await;

    assert_eq!(
        outcome,
        Err(LinkingError::Transport(TransportError::Rejected(
            ErrorCode::Denied
        )))
    );
    assert_eq!(scene.connector.put_attempts().len(), 1);
    assert_eq!(scene.connector.reserved(), 1);
}

#[tokio::test]
async fn the_retry_ends_with_the_refusal_when_the_delivery_grace_is_over() {
    let mut scene = full_queue(1_000);

    let outcome = scene.send(vec![]).await;

    assert_eq!(outcome, Err(quota_refusal()));
    // 20 s apart from the bundle's time: the ninth refusal is at 160 s and the
    // next attempt would fall at 180 s, the end of the 120 s and the 60 s.
    assert_eq!(scene.connector.put_attempts().len(), 9);
    assert_eq!(scene.connector.put_blobs(), Vec::<Vec<u8>>::new());
    assert!(scene.device.pending().is_none(), "nothing was provisioned");
}

#[tokio::test]
async fn a_bundle_dated_ahead_by_the_clock_window_still_gets_at_most_nine_attempts() {
    // E6 takes a bundle up to 300 s ahead of the clock, so the grace deadline
    // alone would allow (180 + 300) / 20 = 24 attempts: the count is enforced.
    let window = i64::try_from(crate::linking::BUNDLE_CLOCK_WINDOW.as_secs()).expect("fits");
    let mut scene = full_queue_with_bundle_at(1_000, window);

    let outcome = scene.send(vec![]).await;

    assert_eq!(outcome, Err(quota_refusal()));
    assert_eq!(scene.connector.put_attempts().len(), 9);
    assert_eq!(scene.connector.reserved(), 9);
}

#[tokio::test]
async fn a_bundle_made_100_seconds_ago_leaves_the_deadline_four_attempts() {
    // The grace ends 80 s from now: the refusals at 0, 20, 40 and 60 s move the
    // clock to 80 s, and the deadline, not the count, ends the retry.
    let mut scene = full_queue_with_bundle_at(1_000, -100);

    let outcome = scene.send(vec![]).await;

    assert_eq!(outcome, Err(quota_refusal()));
    assert_eq!(scene.connector.put_attempts().len(), 4);
}

#[test]
fn the_most_attempts_are_the_grace_over_the_wait() {
    assert_eq!(MAX_PUT_ATTEMPTS, 9);
}

#[tokio::test]
async fn the_code_stays_spent_after_a_retry_gave_up() {
    let mut scene = full_queue(1_000);
    scene.send(vec![]).await.expect_err("refused");

    let second = scene
        .device
        .offer(&scene.connector, &scene.code, CodeOrigin::Pasted)
        .await;

    assert!(matches!(second, Err(LinkingError::AlreadyProvisioned)));
}

#[tokio::test]
async fn a_stored_put_on_the_first_try_does_not_wait() {
    let mut scene = scene();
    scene.device.put_retry_interval = Duration::from_secs(3_600);

    scene.send(vec![]).await.expect("stored at once");

    assert_eq!(scene.connector.put_attempts().len(), 1);
}

#[tokio::test]
async fn the_retry_waits_the_interval_before_each_new_ticket() {
    let mut scene = full_queue(2);
    let wait = Duration::from_millis(40);
    scene.device.put_retry_interval = wait;
    let started = SystemClock.now();

    scene.send(vec![]).await.expect("stored");

    let waited = SystemClock
        .now()
        .duration_since(started)
        .expect("the wall clock did not go back during the test");
    assert!(waited >= wait * 2, "two refusals, two waits: {waited:?}");
}
