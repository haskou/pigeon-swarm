// SPDX-License-Identifier: AGPL-3.0-only
//! A read of a source that takes longer than one window of the program (ADR 0021 section 2.14): it
//! goes on over the windows, its answer is used once, and what a kept answer may not prove is asked
//! anew. The node double answers a read when the test says so; the age of a read is measured on a
//! clock the test moves by hand.

use std::{sync::Arc, time::Duration};

use pigeon_core::payload::BlobSource;
use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::{
    clock::{Clock as _, ManualClock, SystemClock},
    timer::TokioTimer,
};
use pigeon_proto::mailbox_v1::limits::MAX_GET_BLOBS;

use super::{
    super::{
        Take,
        reads::Reads,
        round::{Owed, Rounds},
    },
    doubles::{Fixture, Node, ScriptedOpens, Step, digest_of, text_of},
    reads::{Inbox, SECOND, WINDOW, quiet_window, receiver},
    slow_line::Time,
};
use crate::profile::ReceiveError;

/// How long a read is worth waiting for, as a literal.
const LIMIT: Duration = Duration::from_secs(60);
const BLOB: [u8; 40] = [5; 40];
const OTHER: [u8; 40] = [6; 40];
const BOTH: [BlobSource; 2] = [BlobSource::Mailbox, BlobSource::IntroQueue];

/// 64 blobs that never open, which `opens` refuses for good.
fn a_page_of_garbage(opens: &ScriptedOpens) -> Vec<Vec<u8>> {
    (0..MAX_GET_BLOBS)
        .map(|index| {
            let blob = vec![u8::try_from(index).unwrap(); 41];
            opens.script(&blob, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
            blob
        })
        .collect()
}

// The answer of a read that several windows waited for

#[tokio::test(start_paused = true)]
async fn a_message_arrives_from_a_read_that_three_windows_waited_for() {
    for source in BOTH {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let opens = Box::new(ScriptedOpens::default());
        let mut receiver = fixture.receiver_opening(&node, opens);
        node.put(source, BLOB.to_vec());
        node.silence(source, true);

        for _ in 0..3 {
            quiet_window(&mut receiver).await;
        }
        node.answer_the_read_that_is_out(source);
        let arrived = receiver.receive(WINDOW, SECOND).await;

        assert_eq!(text_of(arrived.ok()), BLOB);
        assert_eq!(node.reads_of(source).len(), 1, "one read of {source:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_mailbox_is_not_read_again_while_the_queue_of_its_round_is_out() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, _clock) = receiver(&fixture, &node);
    node.silence(BlobSource::IntroQueue, true);

    for _ in 0..3 {
        quiet_window(&mut receiver).await;
    }

    assert_eq!(BOTH.map(|source| node.reads_of(source).len()), [1, 1]);
}

/// The time that a wipe of retired prekeys counts from stays the one of the older read.
#[tokio::test(start_paused = true)]
async fn a_notice_of_the_mailbox_brings_its_message_while_the_queue_is_silent() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    node.script_subscribes(BlobSource::Mailbox, &[Ok(())]);
    let opens = Box::new(ScriptedOpens::default());
    let mut receiver = fixture.receiver_opening(&node, opens);
    // The stream comes up after one interval.
    quiet_window(&mut receiver).await;
    node.silence(BlobSource::IntroQueue, true);
    let queue_reads = node.reads_of(BlobSource::IntroQueue).len();
    quiet_window(&mut receiver).await;

    let (arrived, ()) = tokio::join!(receiver.receive(WINDOW, SECOND), async {
        TokioTimer.sleep(SECOND).await;
        node.put(BlobSource::Mailbox, BLOB.to_vec());
        node.notice(BlobSource::Mailbox);
    });

    assert_eq!(text_of(arrived.ok()), BLOB, "in the window of its notice");
    assert_eq!(
        node.reads_of(BlobSource::IntroQueue).len(),
        queue_reads + 1,
        "the read of the queue that was out goes on"
    );
    assert!(node.is_out(BlobSource::IntroQueue));
}

#[tokio::test(start_paused = true)]
async fn a_node_that_gives_notices_without_a_pause_is_read_once_in_half_a_second() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    node.script_subscribes(BlobSource::Mailbox, &[Ok(())]);
    let (mut receiver, _clock) = receiver(&fixture, &node);
    quiet_window(&mut receiver).await;
    node.silence(BlobSource::IntroQueue, true);
    let reads = node.reads_of(BlobSource::Mailbox).len();

    let notices = async {
        loop {
            TokioTimer.sleep(Duration::from_millis(10)).await;
            node.notice(BlobSource::Mailbox);
        }
    };
    tokio::select! {
        () = quiet_window(&mut receiver) => {}
        () = notices => {}
    }

    let reads = node.reads_of(BlobSource::Mailbox).split_off(reads);
    assert!(reads.len() >= 3, "{reads:?}");
    for pair in reads.windows(2) {
        let pause = pair[1].saturating_sub(pair[0]);
        // The stopwatch of the node can be two milliseconds off.
        assert!(pause >= Duration::from_millis(498), "{reads:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_notice_or_the_end_of_the_mailbox_stream_counts_after_a_cut_and_out_of_turn() {
    for ends in [false, true] {
        let (fixture, node) = (Fixture::new(), Node::timed());
        node.script_subscribes(BlobSource::Mailbox, &[Ok(())]);
        let opens = Box::new(ScriptedOpens::default());
        let mut receiver = fixture.receiver_opening(&node, opens);
        quiet_window(&mut receiver).await;
        // The turn of the queue, which stays silent.
        for number in 1..=8_u8 {
            node.put(BlobSource::Mailbox, vec![number; 40]);
            let arrived = receiver.receive(WINDOW, SECOND).await;
            assert_eq!(text_of(arrived.ok()), [number; 40]);
        }
        node.silence(BlobSource::IntroQueue, true);
        node.put(BlobSource::Mailbox, BLOB.to_vec());
        let short = timeout(&TokioTimer, SECOND / 10, receiver.poll()).await;
        assert!(short.is_err(), "the queue has its turn");
        if ends {
            node.end_stream(BlobSource::Mailbox);
        } else {
            node.notice(BlobSource::Mailbox);
        }

        // Cut in the wait for the floor, after the frame was read.
        let short = timeout(&TokioTimer, SECOND / 100, receiver.receive(WINDOW, SECOND)).await;
        assert!(short.is_err(), "inside the floor");
        let arrived = receiver.receive(WINDOW, SECOND).await;

        assert_eq!(text_of(arrived.ok()), BLOB, "the stream ended: {ends}");
        assert!(node.is_out(BlobSource::IntroQueue));
    }
}

// The wait for the queue and what may end it

/// A receiver over `node` that measures its reads on the clocks of the [`Time`] beside it. The
/// stream of the mailbox is up when `has_stream` says so.
async fn with_time<'p>(fixture: &'p Fixture, node: &Node, has_stream: bool) -> (Inbox<'p>, Time) {
    let time = Time::from(ManualClock::at(SystemClock.now()));
    let mut receiver = fixture.receiver_opening(node, Box::new(ScriptedOpens::default()));
    receiver.reads = Box::new(Reads::new(Arc::new(time.monotonic.clone())));
    if has_stream {
        node.script_subscribes(BlobSource::Mailbox, &[Ok(())]);
        time.during(quiet_window(&mut receiver)).await;
    }
    node.silence(BlobSource::IntroQueue, true);
    (receiver, time)
}

/// The node gives notices of the mailbox without a pause.
async fn notices(node: &Node) {
    loop {
        TokioTimer.sleep(Duration::from_millis(10)).await;
        node.notice(BlobSource::Mailbox);
    }
}

/// The node answers each read of the mailbox 35 s after it was asked for, with `message` in it.
async fn slow_mailbox(node: &Node, message: Option<&[u8]>) {
    node.silence(BlobSource::Mailbox, true);
    let mut number = 0;
    loop {
        while !node.is_out(BlobSource::Mailbox) {
            TokioTimer.sleep(Duration::from_millis(10)).await;
        }
        TokioTimer.sleep(35 * SECOND).await;
        if let Some(message) = message {
            number += 1;
            node.put(BlobSource::Mailbox, [message, &[number]].concat());
        }
        node.answer_the_read_that_is_out(BlobSource::Mailbox);
        TokioTimer.sleep(SECOND / 20).await;
    }
}

/// The texts of `windows` windows of the program.
async fn windows(receiver: &mut Inbox<'_>, windows: usize) -> Vec<Vec<u8>> {
    let mut texts = Vec::new();
    for _ in 0..windows {
        let outcome = receiver.receive(WINDOW, SECOND).await;
        texts.extend(outcome.ok().map(|outcome| text_of(Some(outcome))));
    }
    texts
}

/// Without this a program with a silent queue would wait for notices of a stream that is gone.
#[tokio::test(start_paused = true)]
async fn after_the_mailbox_stream_ended_in_the_wait_for_the_queue_the_mailbox_is_read_without_one()
{
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, time) = with_time(&fixture, &node, true).await;

    let ends = async {
        TokioTimer.sleep(SECOND).await;
        node.end_stream(BlobSource::Mailbox);
        // After the read that the end itself brings.
        TokioTimer.sleep(SECOND).await;
        node.put(BlobSource::Mailbox, BLOB.to_vec());
    };
    let program = async { tokio::join!(windows(&mut receiver, 7), ends) };
    let (texts, ()) = time.during(program).await;

    assert_eq!(texts, [BLOB], "no notice told of it");
    assert!(node.is_out(BlobSource::IntroQueue));
}

/// The number that the node of the queue gives is signed only inside its 30 s and only while the
/// queue is waited for, so news that comes again and again must not end that wait again and again.
#[tokio::test(start_paused = true)]
async fn after_a_slow_read_for_news_the_queue_is_waited_for_without_news() {
    for message in [None, Some(&BLOB[..])] {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let (mut receiver, time) = with_time(&fixture, &node, true).await;
        node.notice(BlobSource::Mailbox);
        time.during(quiet_window(&mut receiver)).await;
        assert!(node.is_out(BlobSource::IntroQueue));
        let before = node.reads_of(BlobSource::Mailbox).len();

        let work = async {
            tokio::select! {
                biased;
                () = notices(&node) => {}
                () = slow_mailbox(&node, message) => {}
                _ = windows(&mut receiver, 60) => {}
            }
        };
        time.during(work).await;

        let reads = node.reads_of(BlobSource::Mailbox).split_off(before);
        assert_eq!(reads.len(), 1, "one read for the news: {reads:?}");

        // The wait goes on to its end, and so does the round.
        node.put(BlobSource::IntroQueue, OTHER.to_vec());
        node.answer_the_read_that_is_out(BlobSource::IntroQueue);
        let arrived = time.during(windows(&mut receiver, 1)).await;
        assert_eq!(arrived, [OTHER], "the first message");
    }
}

/// Each read for the news is short here, so only the read of the queue that got no end tells.
#[tokio::test(start_paused = true)]
async fn a_read_of_the_queue_that_news_kept_from_its_end_is_made_again_without_news() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, time) = with_time(&fixture, &node, true).await;
    let work = async {
        tokio::select! {
            biased;
            () = notices(&node) => {}
            _ = windows(&mut receiver, 32) => {}
        }
    };
    time.during(work).await;
    let reads = node.reads_of(BlobSource::Mailbox).len();
    assert!(reads > 60, "the news was read each time: {reads}");

    node.notice(BlobSource::Mailbox);
    time.during(windows(&mut receiver, 5)).await;

    assert_eq!(node.reads_of(BlobSource::Mailbox).len(), reads);
    node.put(BlobSource::IntroQueue, OTHER.to_vec());
    node.answer_the_read_that_is_out(BlobSource::IntroQueue);
    let arrived = time.during(windows(&mut receiver, 1)).await;
    assert_eq!(arrived, [OTHER], "the first message");

    // The news counts again, in the wait for the next read of the queue too.
    time.during(windows(&mut receiver, 2)).await;
    assert!(node.is_out(BlobSource::IntroQueue));
    node.put(BlobSource::Mailbox, BLOB.to_vec());
    node.notice(BlobSource::Mailbox);
    let arrived = time.during(windows(&mut receiver, 1)).await;
    assert_eq!(arrived, [BLOB]);
}

/// Else a silent queue would hold back the mailbox after each of its slow reads.
#[tokio::test(start_paused = true)]
async fn after_a_slow_read_that_no_news_asked_for_the_news_still_counts() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, time) = with_time(&fixture, &node, true).await;
    node.silence(BlobSource::Mailbox, true);
    node.notice(BlobSource::Mailbox);
    time.during(windows(&mut receiver, 17)).await;
    node.answer_the_read_that_is_out(BlobSource::Mailbox);
    node.silence(BlobSource::Mailbox, false);
    time.during(windows(&mut receiver, 1)).await;
    assert!(node.is_out(BlobSource::IntroQueue));

    node.put(BlobSource::Mailbox, BLOB.to_vec());
    node.notice(BlobSource::Mailbox);

    let arrived = time.during(windows(&mut receiver, 1)).await;
    assert_eq!(arrived, [BLOB]);
}

#[test]
fn a_read_for_news_gives_the_queue_its_turn_only_after_more_than_fifteen_seconds() {
    let limit = Duration::from_secs(15);
    for (took, news_counts) in [(limit, true), (limit + Duration::from_nanos(1), false)] {
        let mut rounds = Rounds::default();
        rounds.goes_on_or_begins(Take::Everything, Duration::ZERO);
        rounds.mailbox_has_news();

        rounds.was_read(BlobSource::Mailbox, false, took);

        assert_eq!(rounds.news_counts(), news_counts, "after {took:?}");
    }
}

/// A command reads the mailbox for itself in the turn of the queue. The queue was not asked by that,
/// so the end of its old read is not the one of its turn.
#[test]
fn a_read_of_the_mailbox_does_not_use_up_the_turn_of_the_queue() {
    let mut rounds = Rounds::default();
    rounds.goes_on_or_begins(Take::Everything, Duration::ZERO);
    rounds.got_no_end(BlobSource::IntroQueue);

    rounds.waits_for(BlobSource::Mailbox, false);
    rounds.got_no_end(BlobSource::IntroQueue);
    let owed = rounds.owes();
    assert!(matches!(owed, Some(Owed::Read(BlobSource::IntroQueue))));

    rounds.waits_for(BlobSource::IntroQueue, false);
    rounds.got_no_end(BlobSource::IntroQueue);
    let owed = rounds.owes();
    assert!(matches!(owed, Some(Owed::Read(BlobSource::Mailbox))));
}

/// A read of a turn that was asked for late has its time in the calls after it: only the next one says
/// whether it is asked for anew.
#[test]
fn a_late_read_is_judged_by_the_next_call_alone() {
    let mut rounds = Rounds::default();
    rounds.goes_on_or_begins(Take::Everything, Duration::ZERO);
    let begins = |rounds: &mut Rounds, age| rounds.call_begins(|_| Some(SECOND * age));
    let asks_late = |rounds: &mut Rounds| {
        rounds.got_no_end(BlobSource::IntroQueue);
        rounds.waits_for(BlobSource::Mailbox, true);
        rounds.waits_for(BlobSource::IntroQueue, false);
    };

    asks_late(&mut rounds);
    assert_eq!(begins(&mut rounds, 31), Some(BlobSource::IntroQueue));

    asks_late(&mut rounds);
    assert_eq!(begins(&mut rounds, 30), None);
    assert_eq!(begins(&mut rounds, 31), None);
}

#[tokio::test(start_paused = true)]
async fn with_no_stream_the_mailbox_is_read_again_ten_seconds_into_the_wait_for_the_queue() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, time) = with_time(&fixture, &node, false).await;
    assert_eq!(time.during(windows(&mut receiver, 1)).await, [[]; 0]);
    node.put(BlobSource::Mailbox, BLOB.to_vec());
    let began = time.wall.now();

    // One window of two seconds is over.
    let arrived = time.during(receiver.receive(7 * SECOND, SECOND)).await;
    assert!(arrived.is_err(), "not before the ten seconds");
    let mut texts = Vec::new();
    while texts.is_empty() {
        texts = time.during(windows(&mut receiver, 1)).await;
    }

    assert_eq!(texts, [BLOB]);
    let waited = time.wall.now().duration_since(began).unwrap();
    assert!(waited <= 13 * SECOND, "{waited:?}");
    assert_eq!(node.reads_of(BlobSource::IntroQueue).len(), 1);
    assert!(node.is_out(BlobSource::IntroQueue), "its read goes on");
}

#[tokio::test(start_paused = true)]
async fn with_no_stream_the_ten_seconds_count_from_the_last_read_of_the_mailbox() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, time) = with_time(&fixture, &node, false).await;

    time.during(windows(&mut receiver, 17)).await;

    let reads = node.reads_of(BlobSource::Mailbox);
    assert_eq!(reads.len(), 4, "at 0, 10, 20 and 30 s: {reads:?}");
}

/// The wait for the queue alone holds without a stream too: 25 s of it are over at the end.
#[tokio::test(start_paused = true)]
async fn with_no_stream_a_slow_read_of_the_mailbox_is_not_followed_by_another_one() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, time) = with_time(&fixture, &node, false).await;
    time.during(windows(&mut receiver, 1)).await;

    let work = async {
        tokio::select! {
            biased;
            () = slow_mailbox(&node, None) => {}
            _ = windows(&mut receiver, 34) => {}
        }
    };
    time.during(work).await;

    let reads = node.reads_of(BlobSource::Mailbox);
    assert_eq!(reads.len(), 2, "the first and one after 10 s: {reads:?}");

    // Its outcome still counts when the queue ends.
    node.answer_the_read_that_is_out(BlobSource::IntroQueue);
    let polled = timeout(&TokioTimer, SECOND / 2, receiver.poll()).await;
    assert!(matches!(polled, Ok(Ok(None))), "the round is over");
}

// A program that pauses between its calls

/// Twelve calls of five seconds with two minutes between them, a message of the mailbox before each
/// one, and the number of the call that hands each one out.
async fn calls_with_pauses(node: &Node, receiver: &mut Inbox<'_>, time: &Time) -> Vec<(u8, u8)> {
    let mut arrived = Vec::new();
    for call in 0..12 {
        time.passes_at_once(120 * SECOND).await;
        node.put(BlobSource::Mailbox, vec![call; 40]);
        node.notice(BlobSource::Mailbox);
        let outcome = time.during(receiver.receive(5 * SECOND, SECOND)).await;
        arrived.extend(
            outcome
                .ok()
                .map(|outcome| (call, text_of(Some(outcome))[0])),
        );
    }
    arrived
}

#[tokio::test(start_paused = true)]
async fn a_silent_queue_hides_the_mailbox_for_two_calls_of_a_program_that_pauses() {
    for has_stream in [true, false] {
        let (fixture, node) = (Fixture::new(), Node::default());
        let (mut receiver, time) = with_time(&fixture, &node, has_stream).await;
        if !has_stream {
            // The queue has its turn after these.
            for number in 100..108 {
                node.put(BlobSource::Mailbox, vec![number; 40]);
            }
            assert_eq!(time.during(windows(&mut receiver, 8)).await.len(), 8);
        }

        let arrived = calls_with_pauses(&node, &mut receiver, &time).await;

        assert!(arrived.len() >= 6, "{has_stream}: {arrived:?}");
        let mut last = 0;
        for (call, _) in arrived {
            assert!(call - last < 3, "a call after {last} hands one out");
            last = call;
        }
    }
}

/// The call with which the owned handle reads once, as the application does while its node is away.
#[tokio::test(start_paused = true)]
async fn a_poll_that_hands_out_asks_anew_for_a_read_that_the_call_before_asked_for_late() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, time) = with_time(&fixture, &node, true).await;
    time.during(windows(&mut receiver, 1)).await;
    let reads = || node.reads_of(BlobSource::IntroQueue).len();
    let before = reads();
    time.passes_at_once(56 * SECOND).await;
    // The read gets to its 60 s while this call reads the mailbox for news, so the call asks for it
    // again after that.
    node.silence(BlobSource::Mailbox, true);
    node.notice(BlobSource::Mailbox);
    let late = time.during(async {
        tokio::join!(receiver.receive(10 * SECOND, SECOND), async {
            TokioTimer.sleep(5 * SECOND).await;
            node.answer_the_read_that_is_out(BlobSource::Mailbox);
        })
    });
    assert!(late.await.0.is_err(), "nothing arrived");
    assert_eq!(reads(), before + 1, "asked for late");

    time.passes_at_once(31 * SECOND).await;
    let polled = timeout(&TokioTimer, SECOND / 10, receiver.poll_handing()).await;

    assert!(polled.is_err(), "the queue is still silent");
    assert_eq!(reads(), before + 2, "its number can not be signed any more");
}

// The age of a read and of an outcome

#[tokio::test(start_paused = true)]
async fn an_outcome_of_the_mailbox_more_than_sixty_seconds_old_is_read_again() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    // With its stream up, only the age of the outcome makes the mailbox due.
    node.script_subscribes(BlobSource::Mailbox, &[Ok(())]);
    let (mut receiver, clock) = receiver(&fixture, &node);
    quiet_window(&mut receiver).await;
    node.silence(BlobSource::IntroQueue, true);
    node.notice(BlobSource::Mailbox);
    quiet_window(&mut receiver).await;
    let reads = || node.reads_of(BlobSource::Mailbox).len();
    let before = reads();

    clock.advance(LIMIT);
    quiet_window(&mut receiver).await;
    assert_eq!(reads(), before, "60 s old");
    // The read of the queue is as old, so the queue has its turn. When it ends the round does not.
    clock.advance(Duration::from_nanos(1));
    quiet_window(&mut receiver).await;
    assert_eq!(reads(), before, "after the queue");
    node.answer_the_read_that_is_out(BlobSource::IntroQueue);
    assert!(receiver.poll().await.unwrap().is_none());

    assert_eq!(reads(), before + 1, "and older");
}

#[tokio::test(start_paused = true)]
async fn a_read_more_than_sixty_seconds_old_is_dropped_with_its_answer() {
    for source in BOTH {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let (mut receiver, clock) = receiver(&fixture, &node);
        node.silence(source, true);
        quiet_window(&mut receiver).await;

        clock.advance(LIMIT);
        quiet_window(&mut receiver).await;
        assert_eq!(node.reads_of(source).len(), 1, "{source:?}, 60 s old");
        node.answer_the_read_that_is_out(source);
        clock.advance(Duration::from_nanos(1));
        quiet_window(&mut receiver).await;

        assert_eq!(node.reads_of(source).len(), 2, "{source:?}, and older");
        assert!(node.is_out(source), "the old answer was not taken");
    }
}

// The reads that a send makes for itself

#[tokio::test(start_paused = true)]
async fn the_look_of_a_drain_takes_no_answer_of_a_read_from_before_it() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, _clock) = receiver(&fixture, &node);
    node.silence(BlobSource::Mailbox, true);
    quiet_window(&mut receiver).await;
    node.answer_the_read_that_is_out(BlobSource::Mailbox);
    node.put(BlobSource::Mailbox, BLOB.to_vec());
    node.silence(BlobSource::Mailbox, false);

    let looked = receiver.look_at_own_mailboxes().await.unwrap();

    let looked = looked.looked.expect("the node answered");
    assert!(!looked.all_handled, "what arrived after the read is seen");
}

#[tokio::test(start_paused = true)]
async fn the_read_for_a_new_grant_takes_no_answer_of_a_read_from_before_it() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let opens = ScriptedOpens::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));
    node.silence(BlobSource::Mailbox, true);
    quiet_window(&mut receiver).await;
    node.answer_the_read_that_is_out(BlobSource::Mailbox);
    node.put(BlobSource::Mailbox, BLOB.to_vec());
    node.silence(BlobSource::Mailbox, false);

    receiver.take_grants_from_mailbox().await.unwrap();

    assert_eq!(opens.times_given(&BLOB), 1, "the new blob was opened");
}

// No message twice

#[tokio::test(start_paused = true)]
async fn a_message_confirmed_while_a_page_that_names_it_is_held_comes_once() {
    for source in BOTH {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let opens = ScriptedOpens::default();
        let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));
        node.put(source, BLOB.to_vec());
        let first = receiver.receive(WINDOW, SECOND).await;
        assert_eq!(text_of(first.ok()), BLOB);
        node.silence(source, true);
        quiet_window(&mut receiver).await;
        node.answer_the_read_that_is_out(source);

        receiver.confirm_delivered().await.unwrap();
        assert_eq!(node.held(source), Vec::<Vec<u8>>::new(), "deleted");
        node.silence(source, false);
        quiet_window(&mut receiver).await;

        assert_eq!(opens.times_given(&BLOB), 1, "{source:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_message_given_back_while_a_page_that_names_it_is_held_comes_once_more_and_not_twice() {
    for source in BOTH {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let opens = ScriptedOpens::default();
        let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));
        node.put(source, BLOB.to_vec());
        let (outcome, handout) = receiver.receive_handing(WINDOW, SECOND).await.unwrap();
        node.silence(source, true);
        quiet_window(&mut receiver).await;
        node.answer_the_read_that_is_out(source);

        receiver.give_back(handout, outcome);
        let again = receiver.receive(WINDOW, SECOND).await;
        node.silence(source, false);
        quiet_window(&mut receiver).await;

        assert_eq!(text_of(again.ok()), BLOB);
        assert_eq!(opens.times_given(&BLOB), 1, "{source:?}");
    }
}

// The turn of the queue

#[tokio::test(start_paused = true)]
async fn the_queue_is_read_after_eight_messages_in_a_row_of_the_mailbox() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    for number in 0..24_u8 {
        node.put(BlobSource::Mailbox, vec![number; 40]);
        let arrived = receiver.receive(WINDOW, SECOND).await;

        assert_eq!(text_of(arrived.ok()), [number; 40]);
        assert_eq!(
            node.reads_of(BlobSource::IntroQueue).len(),
            usize::from(number / 8),
            "after message {number}"
        );
    }
}

/// A read that fails costs one turn in 64 messages and not one in 8: the queue of a split role is at
/// another node, which must not hold back what the own one serves.
#[tokio::test(start_paused = true)]
async fn after_a_failed_read_of_the_queue_its_turn_comes_after_sixty_four_messages() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    node.fail_reads(BlobSource::IntroQueue, true);
    let mut turns = Vec::new();

    for number in 1..=90_u8 {
        node.put(BlobSource::Mailbox, vec![number; 40]);
        if number == 73 {
            node.fail_reads(BlobSource::IntroQueue, false);
        }
        let before = node.reads_of(BlobSource::IntroQueue).len();
        let arrived = receiver.receive(WINDOW, SECOND).await;

        assert_eq!(text_of(arrived.ok()), [number; 40]);
        if node.reads_of(BlobSource::IntroQueue).len() > before {
            turns.push(number);
        }
    }

    // The one at 73 is answered, so the next is 8 messages later.
    assert_eq!(turns, [9, 73, 81, 89]);
}

#[tokio::test(start_paused = true)]
async fn a_first_message_arrives_through_a_mailbox_that_always_has_more() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    for number in 0..20_u8 {
        node.put(BlobSource::Mailbox, vec![100 + number; 40]);
    }
    node.put(BlobSource::IntroQueue, BLOB.to_vec());

    for _ in 0..8 {
        let arrived = receiver.receive(WINDOW, SECOND).await;
        assert_ne!(text_of(arrived.ok()), BLOB);
    }

    let ninth = receiver.receive(WINDOW, SECOND).await;
    assert_eq!(text_of(ninth.ok()), BLOB);
}

// What a round leaves out at a cut

#[tokio::test(start_paused = true)]
async fn garbage_is_confirmed_by_one_confirm_that_takes_several_windows() {
    let [mailbox, queue] = BOTH;
    let read_until_then = [vec![mailbox], vec![mailbox, queue]];
    for (source, until_then) in BOTH.into_iter().zip(read_until_then) {
        let (fixture, node) = (Fixture::new(), Node::timed());
        let opens = ScriptedOpens::default();
        let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));
        for blob in a_page_of_garbage(&opens) {
            node.put(source, blob);
        }
        node.put(source, BLOB.to_vec());
        node.hold_confirms(source, true);

        for _ in 0..3 {
            quiet_window(&mut receiver).await;
        }
        assert_eq!(node.confirms_asked(source), 1, "one of {source:?} goes on");
        let reads = || node.reads().into_iter().map(|(source, _)| source);
        assert!(reads().eq(until_then), "the round waits for its confirm");
        node.hold_confirms(source, false);
        let arrived = receiver.receive(WINDOW, SECOND).await;

        assert_eq!(text_of(arrived.ok()), BLOB, "the 65th blob opens");
        // The round went on to its end, and the next one found the blob.
        let next_round = if source == mailbox { 1 } else { 2 };
        assert!(
            reads().eq([mailbox, queue, mailbox, queue]
                .into_iter()
                .take(2 + next_round))
        );
        let confirms = node.confirms();
        assert_eq!(confirms.len(), 1);
        assert_eq!(confirms[0].digests.len(), MAX_GET_BLOBS);
        assert!(!confirms[0].digests.contains(&digest_of(&BLOB)));
    }
}

#[tokio::test(start_paused = true)]
async fn a_full_page_is_followed_by_the_next_one_without_a_notice_after_a_cut() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    for source in BOTH {
        node.script_subscribes(source, &[Ok(())]);
    }
    let opens = ScriptedOpens::default();
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));
    // The streams of both sources come up after one interval.
    quiet_window(&mut receiver).await;
    for blob in a_page_of_garbage(&opens) {
        node.put(BlobSource::Mailbox, blob);
    }
    node.put(BlobSource::Mailbox, BLOB.to_vec());
    node.silence(BlobSource::IntroQueue, true);
    // The window reads at its start, so a notice here would be left over for the next one.
    quiet_window(&mut receiver).await;
    assert_eq!(node.confirms().len(), 1, "the first page was handled");

    node.silence(BlobSource::IntroQueue, false);
    let arrived = receiver.receive(WINDOW, SECOND).await;

    assert_eq!(text_of(arrived.ok()), BLOB, "no notice came for it");
}

// The rounds of the two kinds

#[tokio::test(start_paused = true)]
async fn a_round_for_a_linking_event_ends_nothing_of_a_normal_round() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));
    node.put(BlobSource::Mailbox, OTHER.to_vec());
    node.silence(BlobSource::IntroQueue, true);
    let linking = receiver.receive_linking(WINDOW, SECOND).await;
    assert!(linking.is_err(), "no linking event came");

    let arrived = receiver.receive(WINDOW, SECOND).await;

    assert_eq!(
        text_of(arrived.ok()),
        OTHER,
        "the mailbox was read for the linking alone, so this round reads it again"
    );
}

#[tokio::test(start_paused = true)]
async fn a_round_whose_reads_take_three_windows_each_ends_once() {
    let (fixture, node) = (Fixture::new(), Node::timed());
    let (mut receiver, _clock) = receiver(&fixture, &node);
    let pruned = || fixture.scene.profile.history_prune_time_for_a_test();
    node.hold_reads();
    for source in BOTH {
        for _ in 0..3 {
            quiet_window(&mut receiver).await;
        }
        assert_eq!(pruned(), None, "the round is not over");
        node.answer_the_read_that_is_out(source);
    }

    quiet_window(&mut receiver).await;

    assert!(pruned().is_some(), "the end of the round ran");
    let [mailbox, queue] = BOTH.map(|source| node.reads_of(source).len());
    assert_eq!(
        [mailbox, queue],
        [2, 1],
        "one round, and the next one began"
    );
}
