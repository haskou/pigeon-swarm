// SPDX-License-Identifier: AGPL-3.0-only
//! What the receiver says of the reads of its two sources, one row of the state table of `reads.rs`
//! at a time, against a node double on the paused tokio clock. The receiver is called as the app
//! calls it, with windows of two seconds, and the age of a silence is read from a clock the test
//! moves by hand. One test counts the reads: a silent node is asked no more often than before.

use std::{sync::Arc, time::Duration};

use pigeon_core::payload::BlobSource;
use pigeon_crypto::clock::timeout;
use pigeon_platform::{monotonic::ManualMonotonicClock, timer::TokioTimer};

use super::{
    super::{
        InboxReads, Receiver, SourceRead,
        reads::{Reading, Reads},
    },
    doubles::{Fixture, NamedConnection, Node, OwnConnection, ScriptedOpens, text_of},
};
use crate::{
    error::{SdkError, TransportError},
    port::READ_LIMIT,
};

pub(super) const SECOND: Duration = Duration::from_secs(1);
/// The window of one receive of the app, shorter than the 30 s a request may wait.
pub(super) const WINDOW: Duration = Duration::from_secs(2);

pub(super) type Inbox<'p> = Receiver<'p, OwnConnection, NamedConnection>;

/// A receiver over `node` whose silences are measured on the clock beside it.
pub(super) fn receiver<'p>(fixture: &'p Fixture, node: &Node) -> (Inbox<'p>, ManualMonotonicClock) {
    let clock = ManualMonotonicClock::stopped();
    // The clock of a device that runs for a while: a silence is a difference, never the time itself.
    clock.advance(100 * SECOND);
    let mut receiver = fixture.receiver(node);
    receiver.reads = Box::new(Reads::new(Arc::new(clock.clone())));
    (receiver, clock)
}

/// One window of the app in which no message arrives and no read ends with an error.
pub(super) async fn quiet_window(receiver: &mut Inbox<'_>) {
    let outcome = receiver.receive(WINDOW, SECOND).await;
    assert!(matches!(outcome, Err(SdkError::NothingReceived)));
    assert_eq!(receiver.last_mailbox_error(), None);
    assert_eq!(receiver.last_intro_error(), None);
}

fn state(reads: &InboxReads, source: BlobSource) -> SourceRead {
    match source {
        BlobSource::Mailbox => reads.mailbox().clone(),
        BlobSource::IntroQueue => reads.intro_queue().clone(),
    }
}

fn no_answer_for(seconds: u32) -> SourceRead {
    SourceRead::NoAnswer {
        waited: seconds * SECOND,
    }
}

const BOTH: [BlobSource; 2] = [BlobSource::Mailbox, BlobSource::IntroQueue];

#[tokio::test(start_paused = true)]
async fn a_silent_intro_queue_is_told_beside_a_mailbox_that_answers() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, clock) = receiver(&fixture, &node);
    node.silence(BlobSource::IntroQueue, true);

    quiet_window(&mut receiver).await;
    clock.advance(5 * SECOND);

    let reads = receiver.inbox_reads();
    assert_eq!(reads.mailbox(), &SourceRead::Answered);
    assert_eq!(reads.intro_queue(), &no_answer_for(5));
}

#[tokio::test(start_paused = true)]
async fn a_silent_mailbox_is_told_and_the_queue_it_hides_keeps_its_state() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, clock) = receiver(&fixture, &node);
    node.silence(BlobSource::Mailbox, true);

    quiet_window(&mut receiver).await;
    clock.advance(5 * SECOND);

    let reads = receiver.inbox_reads();
    assert_eq!(reads.mailbox(), &no_answer_for(5));
    assert_eq!(reads.intro_queue(), &SourceRead::NotRead);
    assert_eq!(node.reads_of(BlobSource::IntroQueue), []);
}

#[tokio::test(start_paused = true)]
async fn a_silence_counts_from_its_first_read_until_an_answer_ends_it() {
    for source in BOTH {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let (mut receiver, clock) = receiver(&fixture, &node);
        quiet_window(&mut receiver).await;
        node.silence(source, true);

        for seconds in [0, 20, 40] {
            quiet_window(&mut receiver).await;
            assert_eq!(
                state(&receiver.inbox_reads(), source),
                no_answer_for(seconds),
                "every window of the silence of {source:?} counts from its first read"
            );
            clock.advance(20 * SECOND);
        }

        node.silence(source, false);
        quiet_window(&mut receiver).await;
        assert_eq!(state(&receiver.inbox_reads(), source), SourceRead::Answered);

        node.silence(source, true);
        clock.advance(20 * SECOND);
        quiet_window(&mut receiver).await;
        clock.advance(SECOND);
        assert_eq!(
            state(&receiver.inbox_reads(), source),
            no_answer_for(1),
            "a later silence of {source:?} has its own start"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_failure_stays_through_a_silence_and_ends_with_an_answer() {
    let failed = SourceRead::Failed(TransportError::TimedOut);
    for source in BOTH {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let (mut receiver, clock) = receiver(&fixture, &node);
        node.silence(source, true);
        quiet_window(&mut receiver).await;

        node.silence(source, false);
        node.fail_reads(source, true);
        let outcome = receiver.receive(WINDOW, SECOND).await;
        assert!(matches!(outcome, Err(SdkError::Transport(_))));
        assert_eq!(state(&receiver.inbox_reads(), source), failed);

        node.silence(source, true);
        let outcome = receiver.receive(WINDOW, SECOND).await;
        clock.advance(SECOND);
        assert!(
            matches!(outcome, Err(SdkError::Transport(TransportError::TimedOut))),
            "the window still reports the failure of {source:?}"
        );
        assert_eq!(state(&receiver.inbox_reads(), source), failed);

        node.silence(source, false);
        node.fail_reads(source, false);
        quiet_window(&mut receiver).await;
        assert_eq!(state(&receiver.inbox_reads(), source), SourceRead::Answered);
    }
}

/// Starts a receive that nobody waits for to its end: it is dropped while its read is out.
async fn dropped_receive(receiver: &mut Inbox<'_>) {
    let dropped = timeout(&TokioTimer, SECOND, receiver.receive(WINDOW, SECOND)).await;
    assert!(dropped.is_err(), "the drop comes before the window ends");
}

#[tokio::test(start_paused = true)]
async fn a_receive_that_is_dropped_changes_no_state() {
    for source in BOTH {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let (mut receiver, clock) = receiver(&fixture, &node);
        node.hold_reads();
        dropped_receive(&mut receiver).await;
        assert_eq!(
            state(&receiver.inbox_reads(), source),
            SourceRead::NotRead,
            "nothing is known of {source:?} yet"
        );

        node.silence(BlobSource::Mailbox, false);
        node.silence(BlobSource::IntroQueue, false);
        quiet_window(&mut receiver).await;
        assert_eq!(
            state(&receiver.inbox_reads(), source),
            SourceRead::Answered,
            "the window ended in a wait, so it cut no read of {source:?}"
        );
        node.silence(source, true);
        dropped_receive(&mut receiver).await;
        assert_eq!(state(&receiver.inbox_reads(), source), SourceRead::Answered);

        quiet_window(&mut receiver).await;
        clock.advance(SECOND);
        dropped_receive(&mut receiver).await;
        clock.advance(SECOND);
        assert_eq!(state(&receiver.inbox_reads(), source), no_answer_for(2));
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_counts_when_the_window_cuts_the_work_after_it() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let blob = b"a message whose confirm the node never answers".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    node.hold_confirms(BlobSource::Mailbox, true);
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    let first = receiver.receive(WINDOW, SECOND).await;
    assert_eq!(text_of(first.ok()), blob);

    let second = receiver.receive(WINDOW, SECOND).await;

    assert!(matches!(second, Err(SdkError::NothingReceived)));
    assert_eq!(receiver.inbox_reads().mailbox(), &SourceRead::Answered);
}

/// The reads of a minute of windows. A silent node gets one, which every window goes on with. A node
/// that answers gets three in each window (at the start, after one interval, and the one due as the
/// window ends), and asking for the state makes none.
#[tokio::test(start_paused = true)]
async fn a_silent_node_is_asked_once_and_a_healthy_one_three_times_in_a_window() {
    let reads_in_a_minute = async |silent: bool| {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let (mut receiver, _clock) = receiver(&fixture, &node);
        node.silence(BlobSource::Mailbox, silent);
        for _ in 0..30 {
            quiet_window(&mut receiver).await;
            let _ = receiver.inbox_reads();
        }
        BOTH.map(|source| node.reads_of(source).len())
    };

    assert_eq!(reads_in_a_minute(true).await, [1, 0]);
    assert_eq!(reads_in_a_minute(false).await, [90, 90]);
}

/// The silence counts from the first call of the read, not from the window that told of it: a call
/// that was dropped comes before that window.
#[tokio::test(start_paused = true)]
async fn a_read_that_a_dropped_call_asked_for_is_silent_since_that_call() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, clock) = receiver(&fixture, &node);
    node.silence(BlobSource::Mailbox, true);

    dropped_receive(&mut receiver).await;
    clock.advance(3 * SECOND);
    quiet_window(&mut receiver).await;

    assert_eq!(receiver.inbox_reads().mailbox(), &no_answer_for(3));
}

// A read that times out

/// The record of the reads alone, and the clock it is measured on.
fn record() -> (Reads, ManualMonotonicClock) {
    let clock = ManualMonotonicClock::stopped();
    clock.advance(100 * SECOND);
    (Reads::new(Arc::new(clock.clone())), clock)
}

/// A new read of `source` that ends with `error` after the time it `took`; the state it leaves.
fn ends_after(
    (reads, clock): &mut (Reads, ManualMonotonicClock),
    source: BlobSource,
    took: Duration,
    error: Option<&TransportError>,
) -> SourceRead {
    assert!(!reads.asks(source, Reading::Anew, Some(7)));
    clock.advance(took);
    assert_eq!(reads.ended(source, error), Some(7), "when it was asked for");
    assert_eq!(reads.asked_at(source), None, "it is out no more");
    state(&reads.now(), source)
}

/// A read of 60 s may have asked for its number a second time, so no request of it was over its 30 s.
#[test]
fn a_time_out_is_a_failure_before_the_sixty_seconds_of_the_read_and_no_answer_from_then_on() {
    let timed_out = Some(&TransportError::TimedOut);
    let failed = SourceRead::Failed(TransportError::TimedOut);
    let just_before = READ_LIMIT.saturating_sub(Duration::from_nanos(1));
    for source in BOTH {
        for answered_before in [false, true] {
            for (took, told) in [
                (30 * SECOND, failed.clone()),
                (just_before, failed.clone()),
                (READ_LIMIT, no_answer_for(60)),
                (61 * SECOND, no_answer_for(61)),
            ] {
                let mut record = record();
                if answered_before {
                    let answered = ends_after(&mut record, source, SECOND, None);
                    assert_eq!(answered, SourceRead::Answered);
                }
                let state = ends_after(&mut record, source, took, timed_out);
                assert_eq!(state, told, "{source:?} after {took:?}");
            }
        }
    }
}

#[test]
fn only_a_time_out_at_sixty_seconds_is_no_answer() {
    let refused = TransportError::UnexpectedResponse;
    for source in BOTH {
        let mut record = record();
        let state = ends_after(&mut record, source, READ_LIMIT, Some(&refused));
        assert_eq!(state, SourceRead::Failed(refused.clone()));
        let state = ends_after(&mut record, source, READ_LIMIT, None);
        assert_eq!(state, SourceRead::Answered);
    }
}

#[test]
fn a_time_out_at_sixty_seconds_moves_no_start_of_a_silence_and_takes_no_failure_back() {
    let refused = TransportError::UnexpectedResponse;
    let timed_out = Some(&TransportError::TimedOut);
    for source in BOTH {
        let mut silent = record();
        ends_after(&mut silent, source, READ_LIMIT, timed_out);
        let state = ends_after(&mut silent, source, READ_LIMIT, timed_out);
        assert_eq!(state, no_answer_for(120), "{source:?}, since the first");

        let mut failed = record();
        ends_after(&mut failed, source, SECOND, Some(&refused));
        let state = ends_after(&mut failed, source, READ_LIMIT, timed_out);
        assert_eq!(state, SourceRead::Failed(refused.clone()));
    }
}

/// The poll still ends with the error, and the next read tells a node that is gone.
#[tokio::test(start_paused = true)]
async fn a_read_that_times_out_at_sixty_seconds_ends_its_round_and_the_next_one_tells_a_failure() {
    let failed = SourceRead::Failed(TransportError::TimedOut);
    for source in BOTH {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let (mut receiver, clock) = receiver(&fixture, &node);
        for of in BOTH {
            node.fail_reads(of, true);
        }
        node.silence(source, true);
        let cut = timeout(&TokioTimer, SECOND, receiver.poll()).await;
        assert!(cut.is_err(), "the read of {source:?} is out");
        clock.advance(READ_LIMIT);
        node.silence(source, false);

        let ended = receiver.poll().await;

        let is_timed_out =
            |ended| matches!(ended, Err(SdkError::Transport(TransportError::TimedOut)));
        assert!(is_timed_out(ended), "{source:?}");
        assert_eq!(state(&receiver.inbox_reads(), source), no_answer_for(60));
        assert!(is_timed_out(receiver.poll().await), "{source:?}");
        assert_eq!(state(&receiver.inbox_reads(), source), failed);
    }
}
