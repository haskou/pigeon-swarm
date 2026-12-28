// SPDX-License-Identifier: AGPL-3.0-only
//! When the request to close is seen, and what the point between two rows does.

use std::{
    pin::pin,
    task::{Context, Poll, Waker},
};

use tokio::sync::watch;

use super::Closing;

/// Polls `work` by hand until it ends, and returns what `done` counts after each poll: a loop that
/// gives the thread back between two rows shows one more row for each poll.
pub(crate) fn counted_after_each_poll<T>(
    work: impl Future<Output = T>,
    done: impl Fn() -> usize,
) -> Vec<usize> {
    const MOST_POLLS: usize = 100;
    let mut work = pin!(work);
    let mut counts = Vec::new();
    while counts.len() < MOST_POLLS {
        let polled = work.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        counts.push(done());
        if polled.is_ready() {
            return counts;
        }
    }
    panic!("the work did not end after {MOST_POLLS} polls");
}

/// The signal of a handle that asked for its close already.
pub(crate) fn already_requested() -> Closing {
    let (_gone, requested) = watch::channel(true);
    Closing::of(requested)
}

#[test]
fn a_close_is_requested_by_the_signal_and_by_the_end_of_its_sender_and_never_without_a_handle() {
    let (signal, requested) = watch::channel(false);
    let closing = Closing::of(requested);
    assert!(!closing.is_requested());
    signal.send(true).unwrap();
    assert!(closing.is_requested());

    let (signal, requested) = watch::channel(false);
    let closing = Closing::of(requested);
    drop(signal);
    assert!(closing.is_requested(), "the last handle is gone");

    assert!(!Closing::never().is_requested());
}

#[test]
fn the_wait_for_a_close_ends_with_the_signal_and_never_ends_without_a_handle() {
    let mut context = Context::from_waker(Waker::noop());
    let (signal, requested) = watch::channel(false);
    let mut closing = Closing::of(requested);
    let mut never = Closing::never();
    let mut waits = pin!(closing.fired());
    let mut for_ever = pin!(never.fired());

    assert_eq!(waits.as_mut().poll(&mut context), Poll::Pending);
    signal.send(true).unwrap();

    assert_eq!(waits.as_mut().poll(&mut context), Poll::Ready(()));
    assert_eq!(for_ever.as_mut().poll(&mut context), Poll::Pending);
}

/// A signal reaches its waiters one after another: here the value is set and this one was not told.
#[test]
fn a_wait_that_the_signal_did_not_reach_yet_reads_the_request_itself() {
    let mut context = Context::from_waker(Waker::noop());
    let (signal, requested) = watch::channel(false);
    let mut closing = Closing::of(requested);
    let mut waits = pin!(closing.fired());
    assert_eq!(waits.as_mut().poll(&mut context), Poll::Pending);

    let told = signal.send_if_modified(|requested| {
        *requested = true;
        false
    });

    assert!(!told, "no waiter was woken");
    assert_eq!(waits.as_mut().poll(&mut context), Poll::Ready(()));
}

#[test]
fn a_point_yields_once_before_each_row_but_the_first() {
    let mut context = Context::from_waker(Waker::noop());
    let mut rows = Closing::never().rows();

    assert_eq!(
        pin!(rows.stops()).poll(&mut context),
        Poll::Ready(false),
        "the first row waits for nothing"
    );
    let mut second = pin!(rows.stops());
    assert_eq!(second.as_mut().poll(&mut context), Poll::Pending);
    assert_eq!(second.as_mut().poll(&mut context), Poll::Ready(false));
}

#[test]
fn a_point_stops_at_a_close_that_came_during_its_yield() {
    let mut context = Context::from_waker(Waker::noop());
    let (signal, requested) = watch::channel(false);
    let mut rows = Closing::of(requested).rows();
    assert_eq!(pin!(rows.stops()).poll(&mut context), Poll::Ready(false));
    let mut second = pin!(rows.stops());
    assert_eq!(second.as_mut().poll(&mut context), Poll::Pending);

    signal.send(true).unwrap();

    assert_eq!(second.as_mut().poll(&mut context), Poll::Ready(true));
}
