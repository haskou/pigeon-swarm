// SPDX-License-Identifier: AGPL-3.0-only
//! The turns of the Copy button over a write the test holds: what is written,
//! in which order, and what each press is told. No test writes to a real
//! pasteboard.

use std::sync::Mutex;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use pigeon_platform::clipboard::ClipboardFault;

use super::{Press, Running, SystemPasteboard, THREAD_NAME, Turn, queue};
use crate::backend::own_thread::{no_thread, own_thread};
use crate::port::doubles::block_on;
use crate::port::first_run::{NodeId, PortFuture};
use crate::port::public_copy::{NotCopied, PublicCopy, PublicPasteboard};

/// How long a test waits for a thread before it fails.
const PATIENCE: Duration = Duration::from_secs(20);

/// How a held write ends.
enum End {
    Written,
    Failed,
    Panic,
}

/// The test side of a held write.
struct Hand {
    /// The text of each write, when it starts.
    started: Receiver<String>,
    /// How the write that runs ends.
    end: Sender<End>,
}

impl Hand {
    /// The text of the next write that starts.
    #[track_caller]
    fn next(&self) -> String {
        self.started
            .recv_timeout(PATIENCE)
            .expect("a write that starts")
    }

    /// Ends the write that runs.
    #[track_caller]
    fn end(&self, end: End) {
        self.end.send(end).expect("a write that runs");
    }
}

/// A pasteboard whose every write hangs until the test ends it.
fn held() -> (SystemPasteboard, Hand) {
    let (starts, started) = channel();
    let (end, ends) = channel();
    let ends = Mutex::new(ends);
    let write = move |text: &str| {
        assert_eq!(std::thread::current().name(), Some(THREAD_NAME));
        starts.send(text.to_owned()).expect("the test listens");
        let end = ends.lock().expect("one write at a time").recv();
        match end.expect("the test ends the write") {
            End::Written => Ok(()),
            End::Failed => Err(ClipboardFault::Unavailable),
            End::Panic => panic!("the write of the test panics"),
        }
    };
    let pasteboard = SystemPasteboard::over(write, own_thread);
    (pasteboard, Hand { started, end })
}

fn value(id: &str) -> PublicCopy {
    PublicCopy::NodeId(NodeId::new(id.to_owned()))
}

fn copy(pasteboard: &SystemPasteboard, id: &str) -> PortFuture<Result<(), NotCopied>> {
    pasteboard.copy(value(id))
}

#[test]
fn the_call_returns_while_the_write_hangs() {
    let (pasteboard, hand) = held();
    let answer = copy(&pasteboard, "12D3KooWOne");
    // The call is back and its write has not ended.
    assert_eq!(hand.next(), "12D3KooWOne");
    hand.end(End::Written);
    assert_eq!(block_on(answer), Ok(()));
}

#[test]
fn the_last_press_is_the_last_write() {
    let (pasteboard, hand) = held();
    let first = copy(&pasteboard, "12D3KooWOne");
    assert_eq!(hand.next(), "12D3KooWOne");
    let second = copy(&pasteboard, "12D3KooWTwo");
    let third = copy(&pasteboard, "12D3KooWThree");
    // The second lost its place, and is told so while the first still runs.
    assert_eq!(block_on(second), Err(NotCopied));
    hand.end(End::Written);
    assert_eq!(block_on(first), Ok(()));
    assert_eq!(hand.next(), "12D3KooWThree");
    hand.end(End::Written);
    assert_eq!(block_on(third), Ok(()));
    // Nothing is left of the second, and a later press writes again.
    let fourth = copy(&pasteboard, "12D3KooWFour");
    assert_eq!(hand.next(), "12D3KooWFour");
    hand.end(End::Written);
    assert_eq!(block_on(fourth), Ok(()));
}

#[test]
fn a_failed_write_says_not_copied() {
    let (pasteboard, hand) = held();
    let first = copy(&pasteboard, "12D3KooWOne");
    let second = copy(&pasteboard, "12D3KooWTwo");
    hand.end(End::Failed);
    assert_eq!(block_on(first), Err(NotCopied));
    // The press that waited is written all the same.
    hand.end(End::Written);
    assert_eq!(block_on(second), Ok(()));
}

#[test]
fn after_a_panic_the_press_says_not_copied_and_the_next_one_writes() {
    let (pasteboard, hand) = held();
    let first = copy(&pasteboard, "12D3KooWOne");
    assert_eq!(hand.next(), "12D3KooWOne");
    let waiting = copy(&pasteboard, "12D3KooWTwo");
    hand.end(End::Panic);
    assert_eq!(block_on(first), Err(NotCopied));
    // The state is idle before the answer is out, so this press is not lost.
    let next = copy(&pasteboard, "12D3KooWThree");
    assert_eq!(block_on(waiting), Err(NotCopied));
    assert_eq!(hand.next(), "12D3KooWThree");
    hand.end(End::Written);
    assert_eq!(block_on(next), Ok(()));
}

#[test]
fn dropping_the_adapter_returns_while_a_write_hangs() {
    let (pasteboard, hand) = held();
    let answer = copy(&pasteboard, "12D3KooWOne");
    assert_eq!(hand.next(), "12D3KooWOne");
    drop(pasteboard);
    // The write still hangs: only now does it end.
    hand.end(End::Written);
    assert_eq!(block_on(answer), Ok(()));
}

#[test]
fn a_thread_that_does_not_start_says_not_copied() {
    let pasteboard = SystemPasteboard::over(|_| panic!("no thread runs"), no_thread);
    for id in ["12D3KooWOne", "12D3KooWTwo"] {
        assert_eq!(block_on(copy(&pasteboard, id)), Err(NotCopied));
        assert!(matches!(*pasteboard.shared.turn(), Turn::Idle));
    }
}

#[test]
fn a_write_dropped_before_it_runs_leaves_no_press_waiting() {
    let pasteboard = SystemPasteboard::over(|_| Ok(()), own_thread);
    let shared = &pasteboard.shared;
    let press = |id| {
        let (reply, answer) = tokio::sync::oneshot::channel();
        (
            Press {
                value: value(id),
                reply,
            },
            answer,
        )
    };
    let (first, first_answer) = press("12D3KooWOne");
    let (second, second_answer) = press("12D3KooWTwo");
    let first = queue(shared, first).expect("no write runs");
    assert!(queue(shared, second).is_none());
    // What is dropped with the work of a thread that did not start.
    drop((Running(Some(std::sync::Arc::clone(shared))), first));
    assert!(block_on(first_answer).is_err());
    assert!(block_on(second_answer).is_err());
    assert!(matches!(*shared.turn(), Turn::Idle));
    let next = copy(&pasteboard, "12D3KooWThree");
    assert_eq!(block_on(next), Ok(()));
}
