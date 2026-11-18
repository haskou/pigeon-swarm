// SPDX-License-Identifier: AGPL-3.0-only
//! The LV10 clock (ADR 0025 section 2.8.4; review SL-PS233 F2): a suspend counted by
//! the clock of the wait ends the pending linking, and a clock that stops while
//! the device is suspended would not.
//!
//! Which clock the production `ExistingDevice` is built on is no longer a source
//! scan of this crate (PS-765, holder SL-HOLD-PS765): `MonotonicClock` is sealed in
//! `pigeon-platform`, so the only product implementation is `SuspendCountingClock`;
//! its `start` is banned in `clippy.toml` and called at three reviewed statements;
//! the `Instant` of `std` and of `tokio` is banned there too.

use std::time::Duration;

use super::scene::Scene;
use crate::linking::PENDING_LINKING_TIMEOUT;

#[tokio::test]
async fn a_suspend_counted_by_the_clock_ends_the_pending_linking() {
    let mut scene = Scene::linking(Vec::new()).await;
    let key = super::scene::permanent_key();
    scene.held_and_confirmed(&key, &[]);
    // The device sleeps through the wait: a clock that counts the suspend reads
    // the full timeout later, with the wall clock untouched.
    scene.monotonic.advance(PENDING_LINKING_TIMEOUT);
    assert_eq!(
        scene.apply().await.map(|linked| linked.is_some()).ok(),
        Some(false)
    );
    assert!(scene.device.pending().is_none());
    assert!(
        scene.node.requests().is_empty(),
        "nothing is sent after the timeout"
    );
}

#[tokio::test]
async fn a_clock_that_stops_while_suspended_would_not_end_the_wait() {
    // The control of the test above: the same wait, with no suspend counted,
    // is still pending and step four runs.
    let mut scene = Scene::linking(Vec::new()).await;
    let key = super::scene::permanent_key();
    scene.held_and_confirmed(&key, &[]);
    scene.monotonic.advance(
        PENDING_LINKING_TIMEOUT
            .checked_sub(Duration::from_secs(1))
            .expect("longer than a second"),
    );
    assert!(scene.apply().await.expect("applied").is_some());
}

/// The own-list re-check takes its clock from here (ADR 0027 O1): the clock the
/// device hands out is the one its wait is timed on, so a time moved on that
/// clock moves the one the re-check reads, and a binary has no second origin.
#[tokio::test]
async fn the_clock_a_device_hands_out_is_the_clock_its_wait_is_timed_on() {
    let scene = Scene::linking(Vec::new()).await;
    let handed_out = scene.device.monotonic_clock();
    let before = handed_out.now();

    scene.monotonic.advance(Duration::from_secs(600));

    assert_eq!(
        handed_out.now().checked_sub(before),
        Some(Duration::from_secs(600))
    );
}
