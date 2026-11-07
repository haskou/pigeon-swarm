// SPDX-License-Identifier: AGPL-3.0-only
//! When a request may start (cases 13 to 15): never twice for one list, never
//! at or after the deadline of a linking (LV10), never from a device found
//! removed (ADR 0027 section 2.4).

use std::sync::Arc;

use pigeon_platform::monotonic::ManualMonotonicClock;

use super::{Bench, MULTI_ROUND, OPS, Op, new_key};
use crate::{
    error::SdkError,
    linking::{PENDING_LINKING_TIMEOUT, Publish},
    own_list::OwnListError,
};

#[tokio::test]
async fn a_lost_answer_is_never_sent_again_on_any_operation() {
    for op in OPS {
        for stored in [false, true] {
            let mut bench = Bench::with_second().await;
            let before = bench.node.published().len();
            bench.node.script(&[Publish::Lost { stored }]);

            let _ = bench.run(op).await;

            let sent = bench.node.published();
            assert_eq!(
                sent.len() - before,
                1,
                "{op:?} stored {stored}: one request"
            );
            if op == Op::RevokeOwn {
                continue;
            }
            bench.node.script(&[]);
            bench.run(Op::Linking).await.unwrap();
            let sent_after = bench.node.published();
            assert_eq!(sent_after.len() - before, 2, "{op:?} stored {stored}");
            assert_ne!(sent_after[before], sent_after[before + 1]);
        }
    }
}

/// The window of these tests starts at zero and is over from
/// [`PENDING_LINKING_TIMEOUT`] on (exactly that long after the send counts as
/// over). The doubles below differ in the reading from which it is over.
///
/// Over at the very first reading.
fn clock_over_at_the_first_reading() -> Arc<ManualMonotonicClock> {
    let clock = ManualMonotonicClock::stopped();
    clock.advance(PENDING_LINKING_TIMEOUT);
    Arc::new(clock)
}

/// Inside the window at the first reading, over from the second on.
fn clock_over_from_the_second_reading() -> Arc<ManualMonotonicClock> {
    Arc::new(ManualMonotonicClock::stepping(PENDING_LINKING_TIMEOUT))
}

/// Inside the window at the first two readings, over from the third on.
fn clock_over_from_the_third_reading() -> Arc<ManualMonotonicClock> {
    Arc::new(ManualMonotonicClock::stepping(PENDING_LINKING_TIMEOUT / 2))
}

#[tokio::test]
async fn no_request_starts_when_the_deadline_passed_during_the_signing_and_the_keep() {
    let mut bench = Bench::with_second().await;
    let before = bench.node.published().len();
    // The first reading (before the signing) is inside the window; the one
    // after the keep is not.
    bench.clock = clock_over_from_the_second_reading();

    let result = bench.link(new_key()).await;

    assert!(matches!(result, Err(OwnListError::DeadlineOver)));
    assert_eq!(bench.node.published().len(), before, "no request left");
    assert_eq!(bench.kept_version(), 3, "the list was signed and kept");
}

#[tokio::test]
async fn nothing_is_signed_when_the_deadline_is_over_before_the_signing() {
    let mut bench = Bench::with_second().await;
    let before = bench.node.published().len();
    bench.clock = clock_over_at_the_first_reading();

    let result = bench.link(new_key()).await;

    assert!(matches!(result, Err(OwnListError::DeadlineOver)));
    assert_eq!(bench.node.published().len(), before);
    assert_eq!(bench.kept_version(), 2, "nothing was signed");
}

#[tokio::test]
async fn a_device_found_removed_by_a_served_list_signs_nothing_more_in_that_publication() {
    for op in MULTI_ROUND {
        let mut bench = Bench::with_second().await;
        let before = bench.node.published().len();
        let removing = bench.sibling_removing_this_device(5);
        bench.node.script(&[Publish::Stale(5)]);
        bench.node.serve_when_stale(vec![removing]);

        let result = bench.run(op).await;

        assert!(
            matches!(result, Err(OwnListError::Sdk(SdkError::OwnDeviceRemoved))),
            "{op:?}"
        );
        assert_eq!(bench.node.published().len() - before, 1, "{op:?}");
    }
}

#[tokio::test]
async fn a_device_found_removed_is_refused_before_the_window_is_read_again() {
    let mut bench = Bench::with_second().await;
    let before = bench.node.published().len();
    let removing = bench.sibling_removing_this_device(5);
    // The two readings of round one are inside the window; round two is not.
    bench.clock = clock_over_from_the_third_reading();
    bench.node.script(&[Publish::Stale(5)]);
    bench.node.serve_when_stale(vec![removing]);

    let result = bench.link(new_key()).await;

    assert!(matches!(
        result,
        Err(OwnListError::Sdk(SdkError::OwnDeviceRemoved))
    ));
    assert_eq!(bench.node.published().len() - before, 1);
}
