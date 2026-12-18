// SPDX-License-Identifier: AGPL-3.0-only
//! The bounds of an operation, with short bounds so the tests stay fast.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::sleep;

use super::*;

const SHORT: Bounds = Bounds {
    call: Duration::from_millis(200),
    operation: Duration::from_millis(1_000),
};

/// A value that records its drop, as a zeroizing buffer wipes on drop.
struct Recorded(Arc<AtomicBool>);

impl Drop for Recorded {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn the_store_bounds_are_the_ones_of_the_linux_adapter() {
    assert_eq!(Bounds::OF_THE_STORE.call, Duration::from_secs(2));
    assert_eq!(Bounds::OF_THE_STORE.operation, Duration::from_secs(10));
    #[cfg(target_os = "linux")]
    {
        assert_eq!(CALL_BOUND, pigeon_secret_bus::CALL_BOUND);
        assert_eq!(OPERATION_DEADLINE, pigeon_secret_bus::OPERATION_DEADLINE);
    }
}

#[test]
fn an_operation_within_its_bounds_returns_its_answer() {
    let answer = run_bounded(SHORT, |calls: &Calls<u8>| {
        calls.finished();
        calls.finished();
        Ok(7)
    });
    assert_eq!(answer, Ok(7));
    let failure = run_bounded(SHORT, |_: &Calls<u8>| Err(CallFailure::Status(-25300)));
    assert_eq!(failure, Err(CallFailure::Status(-25300)));
}

#[test]
fn a_call_past_its_bound_is_service_interrupted_and_the_late_answer_is_dropped() {
    let dropped = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&dropped);
    let started = Instant::now();
    let answer = run_bounded(SHORT, move |calls: &Calls<Recorded>| {
        calls.finished();
        sleep(SHORT.call * 2);
        Ok(Recorded(seen))
    });
    assert!(matches!(answer, Err(CallFailure::Bound)));
    assert!(
        started.elapsed() < SHORT.call * 2,
        "the caller left at the call bound"
    );
    let waited = Instant::now();
    while !dropped.load(Ordering::SeqCst) && waited.elapsed() < Duration::from_secs(5) {
        sleep(Duration::from_millis(10));
    }
    assert!(
        dropped.load(Ordering::SeqCst),
        "the late answer is dropped by the worker"
    );
}

#[test]
fn calls_within_their_bound_still_end_at_the_deadline() {
    let started = Instant::now();
    let answer = run_bounded(SHORT, |calls: &Calls<()>| {
        for _ in 0..20 {
            sleep(SHORT.call / 2);
            calls.finished();
        }
        Ok(())
    });
    assert_eq!(answer, Err(CallFailure::Bound));
    let elapsed = started.elapsed();
    assert!(elapsed >= SHORT.operation, "{elapsed:?}");
    assert!(elapsed < SHORT.operation + SHORT.call, "{elapsed:?}");
}

#[test]
fn a_worker_that_ends_without_an_answer_is_unclassified() {
    let answer = run_bounded(SHORT, |_: &Calls<()>| -> Result<(), CallFailure> {
        std::panic::resume_unwind(Box::new("a worker that stops"))
    });
    assert_eq!(answer, Err(CallFailure::UNCLASSIFIED));
}
