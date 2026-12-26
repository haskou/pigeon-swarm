// SPDX-License-Identifier: AGPL-3.0-only
//! The daily prekey step on a line on which no answer comes in one window of the application
//! (ADR 0014 section 2.6.1): each of its requests is made once, the next step comes a day after its
//! end, and one hour after a step that the node left without an answer.

use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode};

use super::{
    super::{
        super::SourceRead,
        slow_line::{Line, SlowDirectory, Time},
    },
    daily::ROTATED,
    intro_directory::{Answer, Asked},
    *,
};
use crate::error::TransportError;

const HOUR: Duration = Duration::from_hours(1);
/// The time of one answer, more than one window.
const SLOW: Duration = Duration::from_secs(3);
/// More windows than a step with two answers needs.
const ENOUGH: usize = 10;

impl Bob {
    fn slow_receiver(
        &self,
        directory: &IntroDirectory,
        line: &Line<DirectoryRequest>,
    ) -> BobReceiver<'_> {
        let slow = SlowDirectory::new(directory.clone(), line.clone());
        self.receiver_opening(Box::new(self.inbox()))
            .with_directory(Box::new(DirectoryClient::new(slow).for_receiver()))
    }
}

/// Bob, a second after his first pair was due, and the time that passes.
async fn due() -> (Bob, Time) {
    let bob = Bob::new().await;
    let time = Time::from(bob.clock.clone());
    let peer = bob.peer.reopened_in(&time.environment());
    let bob = Bob { peer, ..bob };
    bob.pair.set(Some(current_pair(&bob.peer.profile)));
    bob.at(ROTATED + SECOND);
    (bob, time)
}

fn batches(directory: &IntroDirectory) -> Vec<Asked> {
    let asked = directory.asked().into_iter();
    asked
        .filter(|asked| matches!(asked, Asked::Batch(_)))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_step_that_takes_several_windows_sends_one_bundle_and_one_batch_in_a_day() {
    let (bob, time) = due().await;
    let (directory, line) = (IntroDirectory::default(), Line::answering_after(SLOW));
    let mut receiver = bob.slow_receiver(&directory, &line);

    assert!(time.read(&mut receiver, ENOUGH).await.is_none());

    assert!(bob.holds(Key::Pair), "a retired pair is held");
    assert!(bob.pair_has_stamp(), "the answer to the bundle was taken");
    assert_eq!(directory.bundle_versions(), [2]);
    assert_eq!(directory.batches(), 1);

    time.passes(DAY.checked_sub(SLOW * 20).unwrap()).await;
    assert!(time.read(&mut receiver, 3).await.is_none());
    assert_eq!(directory.batches(), 1, "not in the same day");
    time.passes(SLOW * 20).await;
    assert!(time.read(&mut receiver, ENOUGH).await.is_none());
    assert_eq!(directory.bundle_versions(), [2, 2], "a day later");
    assert_eq!(directory.batches(), 2, "a day later");
}

#[tokio::test(start_paused = true)]
async fn a_silent_node_gets_the_same_bytes_again_after_an_hour() {
    let (bob, time) = due().await;
    let (directory, line) = (IntroDirectory::default(), Line::answering_after(SLOW));
    line.set(None);
    let mut receiver = bob.slow_receiver(&directory, &line);

    // Both requests wait their 30 s.
    assert!(time.read(&mut receiver, 25).await.is_none());
    assert_eq!(directory.bundle_versions(), [2]);
    assert_eq!(directory.batches(), 1);
    let ids = bob.peer.profile.held_one_time_prekey_ids().unwrap();

    time.passes(HOUR.checked_sub(SLOW * 10).unwrap()).await;
    assert!(time.read(&mut receiver, 1).await.is_none());
    assert_eq!(line.sent(), 2, "not in the same hour");
    time.passes(SLOW * 10).await;
    assert!(time.read(&mut receiver, 25).await.is_none());

    assert_eq!(directory.bundle_versions(), [2, 2]);
    let batches = batches(&directory);
    assert_eq!(batches.len(), 2, "two requests an hour");
    assert_eq!(batches[0], batches[1], "the same batch");
    let held = bob.peer.profile.held_one_time_prekey_ids().unwrap();
    assert_eq!(held, ids, "no new key");

    // The node answers again: the kept batch is taken, and the next step is a day later.
    line.set(Some(SLOW));
    time.passes(HOUR).await;
    assert!(time.read(&mut receiver, ENOUGH).await.is_none());
    let sent = line.sent();
    time.passes(HOUR * 2).await;
    assert!(time.read(&mut receiver, ENOUGH).await.is_none());
    assert_eq!(line.sent(), sent, "an answered step is not made again");
}

/// Sent a second time as the first, a batch that the node refuses then would have its keys offered
/// again, though the node may hold them.
#[tokio::test(start_paused = true)]
async fn the_answer_to_a_publication_counts_when_nobody_looked_for_a_minute() {
    let (bob, time) = due().await;
    let (directory, line) = (IntroDirectory::default(), Line::answering_after(SLOW));
    let mut receiver = bob.slow_receiver(&directory, &line);
    for _ in 0..ENOUGH {
        if directory.batches() == 0 {
            assert!(time.read(&mut receiver, 1).await.is_none());
        }
    }
    directory.answer_batches(Answer::Says(|_| {
        DirectoryResponse::error(ErrorCode::QuotaExceeded)
    }));

    time.passes(Duration::from_secs(61)).await;
    assert!(time.read(&mut receiver, ENOUGH).await.is_none());

    assert_eq!(line.sent(), 2, "one bundle and one batch");
    assert_eq!(directory.batches(), 1);
}

/// The request ends with its connection, and nothing says what the node did with it.
fn lost() -> Answer {
    let lost = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
    Answer::Fails(TransportError::request(lost))
}

/// The node closes a connection that opened no stream for some time, and on some lines the first
/// request of the step meets that at every unlock. A program that is never open for an hour would
/// then never publish the new pair.
#[tokio::test(start_paused = true)]
async fn a_bundle_whose_connection_was_lost_is_sent_once_more_in_the_same_step() {
    let (bob, time) = due().await;
    let (directory, line) = (IntroDirectory::default(), Line::answering_after(SLOW));
    directory.answer_bundles(lost());
    let mut receiver = bob.slow_receiver(&directory, &line);
    for _ in 0..ENOUGH {
        if directory.bundle_versions().is_empty() {
            assert!(time.read(&mut receiver, 1).await.is_none());
        }
    }
    directory.answer_bundles(Answer::Takes);

    assert!(time.read(&mut receiver, ENOUGH).await.is_none());

    let asked = directory.take_asked();
    let [first, again, Asked::Batch(_)] = asked.as_slice() else {
        panic!("the bundle twice, then one batch: {}", asked.len());
    };
    assert!(matches!(first, Asked::Bundle(_)));
    assert_eq!(first, again, "the same bytes");
    assert!(bob.pair_has_stamp(), "the second answer confirms the pair");
    time.passes(HOUR * 2).await;
    assert!(time.read(&mut receiver, ENOUGH).await.is_none());
    assert_eq!(directory.take_asked(), [], "the step was answered");
    time.passes(DAY).await;
    assert!(time.read(&mut receiver, ENOUGH).await.is_none());
    assert_eq!(directory.bundle_versions(), [2], "a day later");
}

#[tokio::test(start_paused = true)]
async fn a_step_sends_one_request_once_more_and_the_next_step_comes_after_an_hour() {
    let (bob, time) = due().await;
    let (directory, line) = (IntroDirectory::default(), Line::answering_after(SLOW));
    directory.answer_bundles(lost());
    directory.answer_batches(lost());
    let mut receiver = bob.slow_receiver(&directory, &line);

    assert!(time.read(&mut receiver, ENOUGH * 2).await.is_none());

    assert_eq!(directory.bundle_versions(), [2, 2]);
    assert_eq!(directory.batches(), 1, "three requests in all");
    time.passes(HOUR).await;
    assert!(time.read(&mut receiver, ENOUGH * 2).await.is_none());
    assert_eq!(directory.bundle_versions(), [2; 4]);
    assert_eq!(directory.batches(), 2);
}

/// The second sending goes as one of bytes that the node may hold.
#[tokio::test(start_paused = true)]
async fn the_keys_of_a_batch_that_was_lost_and_then_refused_are_offered_to_nobody_again() {
    let (bob, time) = due().await;
    let (directory, line) = (IntroDirectory::default(), Line::answering_after(SLOW));
    directory.answer_batches(lost());
    let mut receiver = bob.slow_receiver(&directory, &line);
    for _ in 0..ENOUGH {
        if directory.batches() == 0 {
            assert!(time.read(&mut receiver, 1).await.is_none());
        }
    }

    directory.answer_batches(Answer::Says(|_| {
        DirectoryResponse::error(ErrorCode::QuotaExceeded)
    }));
    assert!(time.read(&mut receiver, ENOUGH).await.is_none());
    assert!(directory.batches() >= 2, "sent again in the same step");
    directory.answer_batches(Answer::Takes);
    time.passes(DAY).await;
    assert!(time.read(&mut receiver, ENOUGH).await.is_none());

    let batches = batches(&directory);
    let [Asked::Batch(first), Asked::Batch(resent), later @ ..] = batches.as_slice() else {
        panic!("the batch and the same bytes again");
    };
    assert_eq!(first, resent);
    assert!(!later.is_empty(), "a later step asks for room");
    for batch in later {
        let Asked::Batch(batch) = batch else {
            continue;
        };
        let again = |key: &_| first.one_time_prekeys.contains(key);
        assert!(!batch.one_time_prekeys.iter().any(again));
    }
}

#[tokio::test(start_paused = true)]
async fn a_bundle_without_an_answer_stamps_the_pair_thirty_seconds_after_the_bound() {
    let (bob, time) = due().await;
    let (directory, line) = (IntroDirectory::default(), Line::answering_after(SLOW));
    line.set(None);
    {
        let mut receiver = bob.slow_receiver(&directory, &line);
        assert!(time.read(&mut receiver, 25).await.is_none());
    }
    bob.at(ROTATED + GRACE + SECOND);
    let mut receiver = bob.slow_receiver(&directory, &line);

    assert!(time.read(&mut receiver, 5).await.is_none());
    assert!(!bob.pair_has_stamp(), "a cut request did not end");
    assert!(time.read(&mut receiver, 7).await.is_none());

    assert!(bob.pair_has_stamp(), "the request ended with no answer");
    assert!(bob.holds(Key::Pair));
}

// Calls in which no round ends

/// Calls of `receiver`, each with one message to hand out, so no round reaches its end, and with
/// `pause` after each one.
async fn a_message_in_each_of(
    calls: std::ops::Range<u8>,
    pause: Duration,
    (bob, time): &(Bob, Time),
    receiver: &mut BobReceiver<'_>,
) {
    for number in calls {
        bob.node.put(BlobSource::Mailbox, vec![number; 40]);
        let arrived = time.read(receiver, 1).await;
        assert_eq!(text_of(arrived), [number; 40]);
        time.passes_at_once(pause).await;
    }
}

/// A contact with one message for each call of a program, or two slow nodes, would else keep the old
/// pair of the device in use for ever.
#[tokio::test(start_paused = true)]
async fn after_an_hour_with_no_end_of_a_round_the_next_call_makes_the_step_and_the_prune() {
    let pause = Duration::from_mins(5);
    let due = due().await;
    let (bob, time) = &due;
    let (directory, line) = (IntroDirectory::default(), Line::answering_after(SLOW));
    let slow = SlowDirectory::new(directory.clone(), line.clone());
    let mut receiver = bob
        .receiver_opening(Box::new(ScriptedOpens::default()))
        .with_directory(Box::new(DirectoryClient::new(slow).for_receiver()));
    let pruned = || bob.peer.profile.history_prune_time_for_a_test();

    a_message_in_each_of(0..12, pause, &due, &mut receiver).await;
    assert_eq!((line.sent(), pruned()), (0, None), "not in the first hour");

    bob.node.put(BlobSource::Mailbox, vec![12; 40]);
    let cut = time.during(receiver.receive(SECOND, SECOND)).await;
    assert!(cut.is_err(), "the wait for the step takes two seconds");
    assert_eq!(line.sent(), 1, "the step began");
    assert!(pruned().is_some(), "also in a call that is cut");
    assert_eq!(text_of(time.read(&mut receiver, 1).await), [12; 40]);

    a_message_in_each_of(13..20, SECOND, &due, &mut receiver).await;
    assert_eq!(directory.bundle_versions(), [2]);
    assert_eq!(directory.batches(), 1);
    a_message_in_each_of(20..50, pause, &due, &mut receiver).await;
    assert_eq!(line.sent(), 2, "the next step comes a day later");
}

/// The program was away for that hour, so the age of the read says nothing about the node.
#[tokio::test(start_paused = true)]
async fn a_window_that_ends_in_the_step_does_not_tell_the_read_of_a_dropped_call_as_unanswered() {
    let (bob, time) = due().await;
    let (directory, line) = (IntroDirectory::default(), Line::answering_after(SLOW));
    let mut receiver = bob.slow_receiver(&directory, &line);
    bob.node.silence(BlobSource::Mailbox, true);
    let dropped = timeout(&TokioTimer, SECOND, receiver.poll());
    assert!(time.during(dropped).await.is_err(), "the read is out");

    time.passes_at_once(HOUR).await;
    let cut = time.during(receiver.receive(SECOND, SECOND)).await;

    assert!(cut.is_err(), "the wait for the step takes two seconds");
    assert_eq!(line.sent(), 1, "the step began");
    assert_eq!(receiver.inbox_reads().mailbox(), &SourceRead::NotRead);
}
