// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of `Receiver::receive` with the notify streams of the two sources (ADR 0036 sections
//! 2.3 and 2.4): the state table of `notice.rs` one row at a time, then the receiver against a
//! fake port on the paused tokio clock. Times are read from the stopwatch of the node double, in
//! whole milliseconds, so the assertions on them allow the two it can be off by.
//!
//! Rules proved here (the layer where they live is the wait of the receiver; the wire is proved
//! in `pigeon-net` and the adapter in `pigeon-libp2p-client`): a stream that is up is waited on
//! and not polled; every read starts at least 500 ms after the last one; a notice inside the
//! floor gives one read; the poll runs at the caller's interval while a stream is down; a
//! failed subscribe backs off from one interval to 30 s; an unsupported protocol is not asked
//! for again; a full page behind an up stream is read again.

use std::time::Duration;

use pigeon_core::payload::BlobSource;
use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::timer::TokioTimer;

use super::{
    super::{
        MIN_RECEIVE_POLL_INTERVAL, Receiver, Take,
        notice::{RESUBSCRIBE_CAP, Stream, resubscribe_pause},
    },
    doubles::{
        Fixture, NamedConnection, Node, OwnConnection, ScriptedOpens, Step, Stopwatch, text_of,
    },
};
use crate::{
    error::{SdkError, TransportError},
    port::{NoticeEvent, NotifyError},
    profile::ReceiveError,
};

const SECOND: Duration = Duration::from_secs(1);
/// The wait of a test that waits for what it makes happen.
const WINDOW: Duration = Duration::from_secs(120);
/// What a time read from the stopwatch may be off by.
const SLACK: Duration = Duration::from_millis(2);
const IDLE_MAILBOX: BlobSource = BlobSource::Mailbox;
const IDLE_INTRO: BlobSource = BlobSource::IntroQueue;

fn failed() -> NotifyError {
    NotifyError::Failed(TransportError::TimedOut)
}

/// The gaps between consecutive times.
fn gaps(times: &[Duration]) -> Vec<Duration> {
    times
        .windows(2)
        .map(|pair| pair[1].saturating_sub(pair[0]))
        .collect()
}

async fn pause(duration: Duration) {
    TokioTimer.sleep(duration).await;
}

/// `actual` is `expected`, within [`SLACK`].
fn assert_near(actual: Duration, expected: Duration, why: &str) {
    assert!(
        actual.abs_diff(expected) <= SLACK,
        "{why}: {actual:?} is not {expected:?}"
    );
}

/// The times `actual` are the times `expected`, one by one.
fn assert_times(actual: &[Duration], expected: &[Duration], why: &str) {
    assert_eq!(actual.len(), expected.len(), "{why}: {actual:?}");
    for (actual, expected) in actual.iter().zip(expected) {
        assert_near(*actual, *expected, why);
    }
}

/// A node whose two sources both bring a stream up at the first attempt.
fn node_with_streams() -> Node {
    let node = Node::timed();
    node.script_subscribes(IDLE_MAILBOX, &[Ok(())]);
    node.script_subscribes(IDLE_INTRO, &[Ok(())]);
    node
}

// The rows of the table, one function each.

#[test]
fn a_subscribe_that_ends_ok_leaves_the_source_up_whatever_it_failed_before() {
    for failures in [0, 1, 40] {
        assert_eq!(Stream::after_attempt(failures, &Ok(())), Stream::Up);
    }
}

#[test]
fn an_unsupported_protocol_is_final_and_every_other_failure_is_one_more_down() {
    assert_eq!(
        Stream::after_attempt(2, &Err(NotifyError::Unsupported)),
        Stream::Unsupported
    );
    for error in [NotifyError::Denied, NotifyError::NoCapacity, failed()] {
        assert_eq!(
            Stream::after_attempt(2, &Err(error.clone())),
            Stream::Down { failures: 3 },
            "{error:?}"
        );
    }
    assert_eq!(
        Stream::after_attempt(u32::MAX, &Err(NotifyError::Denied)),
        Stream::Down { failures: u32::MAX },
        "the count saturates"
    );
}

#[test]
fn a_notice_keeps_the_stream_up_and_an_end_is_a_down_with_no_failure() {
    assert_eq!(Stream::after_event(NoticeEvent::Notice), Stream::Up);
    assert_eq!(
        Stream::after_event(NoticeEvent::Ended),
        Stream::Down { failures: 0 }
    );
}

#[test]
fn only_a_stream_that_is_up_is_not_polled() {
    assert!(Stream::Down { failures: 0 }.is_polled());
    assert!(Stream::Unsupported.is_polled());
    assert!(!Stream::Up.is_polled());
}

#[test]
fn the_pause_doubles_from_the_interval_to_30_seconds_and_never_falls_below_the_interval() {
    let pauses: Vec<u64> = (0..8)
        .map(|failures| resubscribe_pause(SECOND, failures).as_secs())
        .collect();
    assert_eq!(pauses, [1, 2, 4, 8, 16, 30, 30, 30]);
    assert_eq!(
        resubscribe_pause(MIN_RECEIVE_POLL_INTERVAL, 1),
        SECOND,
        "doubled from the floor"
    );
    assert_eq!(
        resubscribe_pause(Duration::from_secs(60), 0),
        Duration::from_secs(60),
        "an interval over the cap is the pause"
    );
    assert_eq!(
        resubscribe_pause(Duration::from_secs(60), 5),
        Duration::from_secs(60)
    );
    assert_eq!(resubscribe_pause(SECOND, u32::MAX), RESUBSCRIBE_CAP);
}

// The receiver against a fake port, on the paused clock.

/// Brings both streams of `receiver` up: each source is attempted once, one interval in.
async fn bring_both_up(receiver: &mut Receiver<'_, OwnConnection, NamedConnection>) {
    for _ in 0..2 {
        let waited = timeout(
            &TokioTimer,
            WINDOW,
            receiver.wait_for_round(Take::Everything, SECOND, None),
        )
        .await;
        assert!(waited.is_ok(), "an attempt that comes up ends the wait");
    }
    assert_eq!(receiver.notices.streams(), (Stream::Up, Stream::Up));
}

#[tokio::test(start_paused = true)]
async fn a_wait_with_no_stream_ends_at_the_interval() {
    let fixture = Fixture::new();
    let node = Node::timed();
    let mut receiver = fixture.receiver(&node);
    let watch = Stopwatch::start();

    let waited = timeout(
        &TokioTimer,
        WINDOW,
        receiver.wait_for_round(Take::Everything, SECOND, None),
    )
    .await;

    assert!(waited.is_ok(), "the wait ends");
    assert_near(
        watch.read(),
        SECOND,
        "the wait of a connection with no stream",
    );
}

#[tokio::test(start_paused = true)]
async fn a_wait_on_up_streams_ends_with_the_notice_and_not_before() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    let mut receiver = fixture.receiver(&node);
    let watch = Stopwatch::start();
    bring_both_up(&mut receiver).await;
    let start = watch.read();

    let (waited, ended_at) = tokio::join!(
        async {
            let waited = timeout(
                &TokioTimer,
                WINDOW,
                receiver.wait_for_round(Take::Everything, SECOND, None),
            )
            .await;
            (waited, watch.read())
        },
        async {
            pause(5 * SECOND).await;
            node.notice(IDLE_INTRO);
        }
    )
    .0;

    assert!(waited.is_ok(), "the notice ends the wait");
    assert_near(
        ended_at.saturating_sub(start),
        5 * SECOND,
        "the wait on streams that are up",
    );
}

#[tokio::test(start_paused = true)]
async fn a_notice_inside_the_floor_ends_the_wait_when_the_floor_passes() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    let mut receiver = fixture.receiver(&node);
    let watch = Stopwatch::start();
    bring_both_up(&mut receiver).await;
    let start = watch.read();
    receiver.notices.floor_starts(&TokioTimer);
    receiver.notices.new_round();
    node.notice(IDLE_MAILBOX);

    let waited = timeout(
        &TokioTimer,
        WINDOW,
        receiver.wait_for_round(Take::Everything, SECOND, None),
    )
    .await;

    assert!(waited.is_ok(), "the wait ends");
    assert_near(
        watch.read().saturating_sub(start),
        MIN_RECEIVE_POLL_INTERVAL,
        "the notice waits for the floor",
    );
}

#[tokio::test(start_paused = true)]
async fn a_connection_with_no_stream_is_polled_at_the_interval_and_asked_once() {
    let fixture = Fixture::new();
    let node = Node::timed();
    let mut receiver = fixture.receiver(&node);
    let start = Duration::ZERO;

    let ended = receiver.receive(Duration::from_secs(30), SECOND).await;

    assert!(matches!(ended, Err(SdkError::NothingReceived)));
    let reads = node.reads_of(IDLE_MAILBOX);
    assert_near(reads[0], start, "the first round is at once");
    for gap in gaps(&reads) {
        assert_near(gap, SECOND, "the poll");
    }
    assert!(
        (30..=31).contains(&reads.len()),
        "one read each second of 30: {reads:?}"
    );
    assert_times(
        &node.subscribed_at(IDLE_MAILBOX),
        &[start + SECOND],
        "mailbox",
    );
    assert_times(&node.subscribed_at(IDLE_INTRO), &[start + SECOND], "intro");
    assert_eq!(
        receiver.notices.streams(),
        (Stream::Unsupported, Stream::Unsupported)
    );
}

#[tokio::test(start_paused = true)]
async fn an_unsupported_protocol_is_never_asked_for_again_on_the_connection() {
    let fixture = Fixture::new();
    let node = Node::timed();
    node.script_subscribes(IDLE_MAILBOX, &[Err(NotifyError::Unsupported), Ok(())]);
    let mut receiver = fixture.receiver(&node);

    let _ = receiver.receive(WINDOW, SECOND).await;

    assert_eq!(
        node.subscribed_at(IDLE_MAILBOX).len(),
        1,
        "the second outcome, an Ok, is never used"
    );
    let reads = node.reads_of(IDLE_MAILBOX).len();
    assert!(
        (120..=121).contains(&reads),
        "the source is polled for the whole window: {reads}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_comes_up_is_read_once_and_then_nothing_is_read_while_idle() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    let mut receiver = fixture.receiver(&node);
    let start = Duration::ZERO;

    let ended = receiver.receive(WINDOW, SECOND).await;

    assert!(matches!(ended, Err(SdkError::NothingReceived)));
    // The first round, the one read after the first subscribe at 1 s, and the one read after
    // the second, which waited for the floor of the round before it.
    assert_times(
        &node.reads_of(IDLE_MAILBOX),
        &[
            start,
            start + SECOND,
            start + SECOND + MIN_RECEIVE_POLL_INTERVAL,
        ],
        "reads",
    );
    assert_times(
        &node.subscribed_at(IDLE_MAILBOX),
        &[start + SECOND],
        "mailbox",
    );
    assert_times(
        &node.subscribed_at(IDLE_INTRO),
        &[start + SECOND + MIN_RECEIVE_POLL_INTERVAL],
        "intro",
    );
    assert_eq!(receiver.notices.streams(), (Stream::Up, Stream::Up));
}

#[tokio::test(start_paused = true)]
async fn a_notice_after_an_idle_period_is_read_at_once() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    let mut receiver = fixture.receiver(&node);
    let start = Duration::ZERO;
    let landing = Duration::from_secs(100);

    let (_, ()) = tokio::join!(receiver.receive(Duration::from_secs(150), SECOND), async {
        pause(landing).await;
        node.notice(IDLE_MAILBOX);
    });

    let reads = node.reads_of(IDLE_MAILBOX);
    assert_eq!(reads.len(), 4, "{reads:?}");
    assert_near(
        reads[3],
        start + landing,
        "the read follows the notice at once",
    );
}

#[tokio::test(start_paused = true)]
async fn notices_inside_the_floor_give_one_read_at_its_end() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    let mut receiver = fixture.receiver(&node);
    let start = Duration::ZERO;
    let landing = Duration::from_secs(100);

    let (_, ()) = tokio::join!(receiver.receive(Duration::from_secs(150), SECOND), async {
        pause(landing).await;
        node.notice(IDLE_MAILBOX);
        for _ in 0..3 {
            pause(Duration::from_millis(100)).await;
            node.notice(IDLE_MAILBOX);
        }
    });

    let reads = node.reads_of(IDLE_MAILBOX);
    assert_times(
        &reads[3..],
        &[start + landing, start + landing + MIN_RECEIVE_POLL_INTERVAL],
        "one read for the first notice and one, at the end of the floor, for the three inside it",
    );
}

#[tokio::test(start_paused = true)]
async fn a_notice_of_the_intro_stream_starts_a_round_that_reads_both_sources() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    let mut receiver = fixture.receiver(&node);
    let landing = Duration::from_secs(100);

    let (_, ()) = tokio::join!(receiver.receive(Duration::from_secs(150), SECOND), async {
        pause(landing).await;
        node.notice(IDLE_INTRO);
    });

    let (mailbox, intro) = (node.reads_of(IDLE_MAILBOX), node.reads_of(IDLE_INTRO));
    assert_eq!(mailbox.len(), 4);
    assert_times(&intro, &mailbox, "each round reads both, at the same time");
}

#[tokio::test(start_paused = true)]
async fn the_blob_of_a_notice_is_returned_by_the_receive_that_waited_for_it() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    let blob = b"a message that lands while the stream is up".to_vec();
    let mut receiver = fixture.receiver_opening(&node, Box::new(ScriptedOpens::default()));

    let (outcome, ()) = tokio::join!(receiver.receive(WINDOW, SECOND), async {
        pause(Duration::from_secs(100)).await;
        node.put(IDLE_MAILBOX, blob.clone());
        node.notice(IDLE_MAILBOX);
    });

    assert_eq!(text_of(Some(outcome.unwrap())), blob);
}

#[tokio::test(start_paused = true)]
async fn an_ended_stream_is_polled_and_asked_for_again_after_one_interval() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    node.script_subscribes(IDLE_MAILBOX, &[Ok(())]);
    let mut receiver = fixture.receiver(&node);
    let start = Duration::ZERO;
    let ending = Duration::from_secs(100);

    let (_, ()) = tokio::join!(receiver.receive(Duration::from_secs(110), SECOND), async {
        pause(ending).await;
        node.end_stream(IDLE_MAILBOX);
    });

    assert_times(
        &node.subscribed_at(IDLE_MAILBOX),
        &[start + SECOND, start + ending + SECOND],
        "the pause after an end is one interval, not a doubled one",
    );
    let reads = node.reads_of(IDLE_MAILBOX);
    let read_at = |time: Duration| reads.iter().any(|read| read.abs_diff(time) <= SLACK);
    assert!(
        read_at(start + ending),
        "the end starts a round, so nothing is missed between the stream and the poll: {reads:?}"
    );
    assert!(
        read_at(start + ending + SECOND),
        "and the read after the second subscribe is at its time: {reads:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_subscribe_waits_twice_as_long_each_time_up_to_30_seconds_and_the_poll_goes_on() {
    let fixture = Fixture::new();
    let node = Node::timed();
    node.script_subscribes(
        IDLE_MAILBOX,
        &std::array::from_fn::<_, 9, _>(|_| Err(failed())),
    );
    node.script_subscribes(IDLE_INTRO, &[Err(NotifyError::Unsupported)]);
    let mut receiver = fixture.receiver(&node);
    let start = Duration::ZERO;

    let _ = receiver.receive(Duration::from_secs(150), SECOND).await;

    let attempts = node.subscribed_at(IDLE_MAILBOX);
    assert_near(
        attempts[0],
        start + SECOND,
        "the first attempt is after one interval",
    );
    for (gap, seconds) in gaps(&attempts).into_iter().zip([2, 4, 8, 16, 30, 30, 30]) {
        assert_near(
            gap,
            Duration::from_secs(seconds),
            "the pause between attempts",
        );
    }
    for gap in gaps(&node.reads_of(IDLE_MAILBOX)) {
        assert_near(
            gap,
            SECOND,
            "the poll runs every interval through the failures",
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_denied_and_a_full_node_each_leave_the_poll_and_a_later_attempt_is_made() {
    let fixture = Fixture::new();
    let node = Node::timed();
    node.script_subscribes(
        IDLE_MAILBOX,
        &[
            Err(NotifyError::Denied),
            Err(NotifyError::NoCapacity),
            Ok(()),
        ],
    );
    let mut receiver = fixture.receiver(&node);
    let start = Duration::ZERO;

    let _ = receiver.receive(Duration::from_secs(60), SECOND).await;

    assert_times(
        &node.subscribed_at(IDLE_MAILBOX),
        &[start + SECOND, start + 3 * SECOND, start + 7 * SECOND],
        "one interval, then two, then four, and the third attempt is up",
    );
    assert_eq!(receiver.notices.streams().0, Stream::Up);
}

#[tokio::test(start_paused = true)]
async fn a_source_whose_stream_is_down_is_polled_while_the_other_is_waited_on() {
    let fixture = Fixture::new();
    let node = Node::timed();
    node.script_subscribes(IDLE_MAILBOX, &[Ok(())]);
    let mut receiver = fixture.receiver(&node);
    let start = Duration::ZERO;

    let _ = receiver.receive(Duration::from_secs(20), SECOND).await;

    assert_eq!(
        receiver.notices.streams(),
        (Stream::Up, Stream::Unsupported)
    );
    let reads = node.reads_of(IDLE_INTRO);
    assert!(
        (20..=21).contains(&reads.len()),
        "the intro queue is polled each second of 20: {reads:?}"
    );
    assert_near(reads[0], start, "the first round is at once");
}

#[tokio::test(start_paused = true)]
async fn a_full_page_behind_an_up_stream_is_read_again_after_the_floor_with_no_notice() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    let opens = ScriptedOpens::default();
    let start = Duration::ZERO;
    let landing = Duration::from_secs(100);
    let garbage: Vec<Vec<u8>> = (0..64_u8).map(|index| vec![index; 40]).collect();
    for blob in &garbage {
        opens.script(blob, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
    }
    let honest = b"the 65th blob, behind a full page".to_vec();
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    let (outcome, ()) = tokio::join!(receiver.receive(WINDOW, SECOND), async {
        pause(landing).await;
        for blob in &garbage {
            node.put(IDLE_MAILBOX, blob.clone());
        }
        node.put(IDLE_MAILBOX, honest.clone());
        node.notice(IDLE_MAILBOX);
    });

    assert_eq!(text_of(Some(outcome.unwrap())), honest);
    let reads = node.reads_of(IDLE_MAILBOX);
    assert_times(
        &reads[3..],
        &[start + landing, start + landing + MIN_RECEIVE_POLL_INTERVAL],
        "the second page is read at the end of the floor, with no notice and no wait of the poll",
    );
}

#[tokio::test(start_paused = true)]
async fn every_read_of_a_source_starts_at_least_500_ms_after_the_last() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    let mut receiver = fixture.receiver(&node);

    let (_, ()) = tokio::join!(receiver.receive(Duration::from_secs(150), SECOND), async {
        // A node that writes a notice at once, again and again.
        for _ in 0..40 {
            pause(Duration::from_millis(7)).await;
            node.notice(IDLE_MAILBOX);
            node.notice(IDLE_INTRO);
        }
        pause(Duration::from_secs(20)).await;
        node.end_stream(IDLE_MAILBOX);
    });

    for source in [IDLE_MAILBOX, IDLE_INTRO] {
        let reads = node.reads_of(source);
        let shortest = gaps(&reads).into_iter().min().unwrap();
        assert!(
            shortest + SLACK >= MIN_RECEIVE_POLL_INTERVAL,
            "{source:?}: {shortest:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_interval_below_the_floor_is_refused_before_a_stream_is_asked_for() {
    let fixture = Fixture::new();
    let node = node_with_streams();
    let mut receiver = fixture.receiver(&node);

    let refused = receiver
        .receive(Duration::from_secs(5), Duration::from_millis(499))
        .await;

    assert!(matches!(
        refused,
        Err(SdkError::PollIntervalBelowFloor { .. })
    ));
    assert!(matches!(node.subscribed_at(IDLE_MAILBOX).as_slice(), []));
    assert!(matches!(node.reads().as_slice(), []));
}

#[tokio::test(start_paused = true)]
async fn a_removed_device_asks_for_no_intro_stream_and_its_next_attempt_waits_longer() {
    let fixture = Fixture::unbaselined();
    let node = Node::timed();
    // The mailbox attempt ends first and does not return, so the intro attempt is reached.
    node.script_subscribes(IDLE_MAILBOX, &[Err(NotifyError::Unsupported)]);
    node.script_subscribes(IDLE_INTRO, &[Ok(())]);
    let mut receiver = fixture.receiver(&node);

    let (outcome, ()) = tokio::join!(receiver.receive(WINDOW, 2 * SECOND), async {
        pause(SECOND).await;
        fixture.scene.remove_this_device();
    });

    assert!(matches!(outcome, Err(SdkError::OwnDeviceRemoved)));
    assert!(
        matches!(node.subscribed_at(IDLE_INTRO).as_slice(), []),
        "no subscribe is signed for a removed device"
    );
    assert_eq!(
        receiver.notices.streams().1,
        Stream::Down { failures: 1 },
        "the attempt that was not made counts as one that failed"
    );
}

#[tokio::test(start_paused = true)]
async fn a_receive_cut_inside_a_subscribe_leaves_the_source_down_and_the_next_receive_asks_again() {
    let fixture = Fixture::new();
    let node = Node::timed();
    node.stall_subscribes(IDLE_MAILBOX, 1);
    node.script_subscribes(IDLE_MAILBOX, &[Ok(())]);
    let mut receiver = fixture.receiver(&node);

    // The first subscribe is due at 1 s and never answers; the receive ends at 1.5 s inside it.
    let cut = receiver.receive(Duration::from_millis(1_500), SECOND).await;
    assert!(matches!(cut, Err(SdkError::NothingReceived)));
    assert_eq!(receiver.notices.streams().0, Stream::FRESH);

    // A second receive must not poll the sleep that ended before the cut.
    let again = receiver.receive(Duration::from_secs(5), SECOND).await;

    assert!(matches!(again, Err(SdkError::NothingReceived)));
    let attempts = node.subscribed_at(IDLE_MAILBOX);
    assert_eq!(attempts.len(), 2, "{attempts:?}");
    assert_near(attempts[0], SECOND, "the attempt that was cut");
    assert_near(
        attempts[1],
        Duration::from_millis(2_500),
        "one pause of an interval after the second receive began, not at once",
    );
    assert_eq!(receiver.notices.streams().0, Stream::Up);
}
