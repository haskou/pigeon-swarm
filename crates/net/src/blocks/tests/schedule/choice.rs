// SPDX-License-Identifier: AGPL-3.0-only
//! Which replica gets the next stream, and which stream the next piece.

use std::io;

use super::{
    super::super::{AskError, DownloadSettings, schedule::Event},
    End, Order, Plan, START, asks, closes, just_before, opens, replicas, seconds,
};

#[test]
fn one_stream_until_the_first_whole_range_then_all_and_back_to_one() {
    let (mut plan, orders) = Plan::start(200, &replicas(1, 4), DownloadSettings::default());
    let [first] = opens(&orders, [0]);
    let orders = plan.opened(START, first);
    assert_eq!(asks(&orders), [(first, 0..16)]);
    opens(&orders, []);
    let orders = plan.blocks(seconds(1), first, 15);
    assert_eq!(orders, [], "orders inside the first range");

    let orders = plan.blocks(seconds(2), first, 1);
    let [second, third, fourth] = opens(&orders, [0, 0, 0]);
    assert_eq!(asks(&orders), [(first, 16..32)]);
    let more = [(second, 32..48), (third, 48..64), (fourth, 64..80)];
    for (stream, blocks) in more {
        let orders = plan.opened(seconds(2), stream);
        assert_eq!(asks(&orders), [(stream, blocks)]);
        opens(&orders, []);
    }

    // The new streams had no whole range yet. They fail side by side, which is
    // one failed try and not three.
    for stream in [second, third, fourth] {
        let orders = plan.fails(seconds(12), stream, AskError::TimedOut);
        assert_eq!(orders, [], "orders in the pause");
    }
    // The first stream still runs, and it is as many as the replica may have.
    assert_eq!(
        plan.time(seconds(22)),
        [],
        "a second stream after the pause"
    );
    let orders = plan.blocks(seconds(23), first, 16);
    opens(&orders, [0, 0, 0]);
}

#[test]
fn every_replica_has_a_stream_before_one_has_two() {
    // Never more new streams than pieces.
    let (_, orders) = Plan::start(17, &replicas(5, 4), DownloadSettings::default());
    opens(&orders, [0, 1]);

    let settings = DownloadSettings {
        streams_in_all: 4,
        ..DownloadSettings::default()
    };
    let (mut plan, orders) = Plan::start(500, &replicas(5, 4), settings);
    let streams = opens(&orders, [0, 1, 2, 3]);
    for (stream, start) in streams.into_iter().zip([0, 16, 32, 48]) {
        let orders = plan.opened(START, stream);
        assert_eq!(asks(&orders), [(stream, start..start + 16)]);
    }
    // The first replica may have four streams now, and every place is taken.
    let orders = plan.blocks(seconds(1), streams[0], 16);
    opens(&orders, []);
    // A place is free: the replica without a stream comes before the first one.
    let orders = plan.fails(seconds(2), streams[1], AskError::TimedOut);
    opens(&orders, [4]);
    // Now each has one or is in its pause, and the first one gets its second.
    let orders = plan.fails(seconds(3), streams[2], AskError::TimedOut);
    opens(&orders, [0]);
}

#[test]
fn a_returned_piece_goes_first_and_to_a_replica_with_fewer_failed_tries() {
    let interrupted = || AskError::Interrupted(io::ErrorKind::UnexpectedEof.into());

    let settings = DownloadSettings {
        streams_in_all: 2,
        ..DownloadSettings::default()
    };
    let (mut plan, orders) = Plan::start(100, &replicas(2, 4), settings);
    let [short, whole] = opens(&orders, [0, 1]);
    plan.opened(START, short);
    plan.opened(START, whole);
    plan.blocks(seconds(1), short, 3);
    let orders = plan.fails(seconds(2), short, interrupted());
    opens(&orders, []);
    let orders = plan.blocks(seconds(3), whole, 16);
    let ranges = asks(&orders);
    assert_eq!(ranges, [(whole, 3..16)], "the rest before a new piece");

    // One stream for three replicas. The first one failed once, long ago, and
    // the second one has no failed try when its stream comes to its normal end.
    let settings = DownloadSettings {
        streams_in_all: 1,
        ..DownloadSettings::default()
    };
    let (mut plan, orders) = Plan::start(100, &replicas(3, 4), settings);
    let [silent] = opens(&orders, [0]);
    plan.opened(START, silent);
    let orders = plan.fails(seconds(10), silent, AskError::TimedOut);
    let [good] = opens(&orders, [1]);
    let orders = plan.opened(seconds(10), good);
    assert_eq!(asks(&orders), [(good, 0..16)]);
    plan.blocks(seconds(50), good, 16);
    let orders = plan.fails(seconds(51), good, interrupted());
    let [next] = opens(&orders, [1]);
    let orders = plan.opened(seconds(51), next);
    assert_eq!(asks(&orders), [(next, 16..32)]);
}

#[test]
fn a_stream_ordered_before_the_counted_end_is_the_same_failed_try() {
    let settings = DownloadSettings {
        retry_limit: 2,
        ..DownloadSettings::default()
    };
    let (mut plan, orders) = Plan::start(200, &replicas(1, 4), settings);
    let [first] = opens(&orders, [0]);
    plan.opened(START, first);
    let orders = plan.blocks(seconds(2), first, 16);
    let [second, third, _] = opens(&orders, [0, 0, 0]);
    plan.opened(seconds(2), second);
    let orders = plan.fails(seconds(3), second, AskError::TimedOut);
    assert_eq!(orders, [], "the first failed try");
    // It opens late, and is still a stream of the same outage.
    plan.opened(seconds(4), third);
    let orders = plan.fails(seconds(14), third, AskError::TimedOut);
    let has_end = orders.iter().any(|order| matches!(order, Order::End(_)));
    assert!(!has_end, "{orders:?}");
}

#[test]
fn a_stream_that_never_opens_is_closed_after_the_time_to_give_up() {
    let settings = DownloadSettings {
        give_up_after: seconds(100),
        ..DownloadSettings::default()
    };
    let (mut plan, orders) = Plan::start(48, &replicas(2, 1), settings);
    let [never, slow] = opens(&orders, [0, 1]);
    plan.opened(START, slow);
    for now in [29, 58, 87] {
        assert_eq!(plan.blocks(seconds(now), slow, 1), []);
    }
    assert_eq!(plan.0.next_time(), Some(seconds(100)));
    assert_eq!(plan.time(just_before(seconds(100))), []);
    assert_eq!(plan.time(seconds(100)), [Order::Close(never)]);
    // It was a failed try with its pause.
    assert_eq!(plan.time(just_before(seconds(110))), []);
    opens(&plan.time(seconds(110)), [0]);
}

#[test]
fn an_event_of_a_stream_that_is_gone_changes_nothing() {
    let (mut plan, orders) = Plan::start(32, &replicas(2, 1), DownloadSettings::default());
    let [gone, good] = opens(&orders, [0, 1]);
    plan.opened(START, gone);
    plan.opened(START, good);
    plan.fails(seconds(1), gone, AskError::Unavailable);
    for event in [
        Event::Opened(gone),
        Event::Verified(gone),
        Event::Kept(gone),
        Event::AskFailed(gone, AskError::Unavailable),
    ] {
        let text = format!("{event:?}");
        assert_eq!(plan.0.on(event, seconds(2)), [], "{text}");
    }
    // The other replica gives every block: none was taken for delivered.
    let orders = plan.blocks(seconds(3), good, 16);
    assert_eq!(asks(&orders), [(good, 0..16)]);
    assert_eq!(closes(&orders), []);
    let orders = plan.blocks(seconds(4), good, 16);
    assert_eq!(orders, [Order::End(End::Whole)]);
}
