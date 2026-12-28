// SPDX-License-Identifier: AGPL-3.0-only
//! The events of a download, one test for each row of their table.

use std::io;

use super::{
    super::super::{AnswerFault, AskError, DownloadSettings, schedule::Event},
    End, Order, Plan, START, StreamId, asks, closes, just_before, opens, replicas, seconds,
    unavailable,
};
use crate::bulk::OpenFailure;

fn interrupted() -> AskError {
    AskError::Interrupted(io::ErrorKind::ConnectionReset.into())
}

/// Settings with one stream in all, and a replica that is out after `tries`.
fn one_stream(retry_limit: u32) -> DownloadSettings {
    DownloadSettings {
        streams_in_all: 1,
        retry_limit,
        ..DownloadSettings::default()
    }
}

/// A download of `blocks` from one replica, whose first stream has its range.
fn one_replica(blocks: u64, settings: DownloadSettings) -> (Plan, StreamId) {
    let (mut plan, orders) = Plan::start(blocks, &replicas(1, 4), settings);
    let [stream] = opens(&orders, [0]);
    let orders = plan.opened(START, stream);
    assert_eq!(asks(&orders), [(stream, 0..blocks.min(16))]);
    (plan, stream)
}

/// Checks that the replica gets no stream before `time`, and one then.
#[track_caller]
fn opens_at(plan: &mut Plan, time: u64) -> StreamId {
    assert_eq!(plan.0.next_time(), Some(seconds(time)));
    let early = plan.time(just_before(seconds(time)));
    assert_eq!(early, [], "orders before {time} s");
    let [stream] = opens(&plan.time(seconds(time)), [0]);
    stream
}

#[test]
fn a_verified_block_shortens_the_piece_and_clears_the_failed_tries() {
    let (mut plan, stream) = one_replica(16, one_stream(2));
    assert_eq!(plan.fails(seconds(10), stream, AskError::TimedOut), []);
    let stream = opens_at(&mut plan, 20);
    plan.opened(seconds(20), stream);
    plan.blocks(seconds(21), stream, 1);
    // The second failed try, and the first one since a block.
    assert_eq!(plan.fails(seconds(22), stream, interrupted()), []);
    let stream = opens_at(&mut plan, 32);
    let orders = plan.opened(seconds(32), stream);
    assert_eq!(asks(&orders), [(stream, 1..16)]);
}

#[test]
fn a_whole_range_gives_the_replica_all_the_streams_of_its_source() {
    for (streams, more) in [(1, 0), (2, 1), (7, 6)] {
        let settings = DownloadSettings::default();
        let (mut plan, orders) = Plan::start(1000, &replicas(1, streams), settings);
        let [stream] = opens(&orders, [0]);
        plan.opened(START, stream);
        let orders = plan.blocks(seconds(1), stream, 16);
        assert_eq!(super::sources_of(&orders), vec![0; more], "of {streams}");
        assert_eq!(asks(&orders), [(stream, 16..32)]);
    }
}

#[test]
fn a_replica_that_cannot_serve_the_object_is_out() {
    type Refusal = fn(StreamId) -> Event;
    // Each with the replicas that had a try by then.
    let out: [(Refusal, usize); 3] = [
        (|id| Event::AskFailed(id, AskError::Unavailable), 1),
        (|id| Event::OpenFailed(id, OpenFailure::Unsupported), 1),
        // Nothing was sent, so this replica had no try.
        (|id| Event::OpenFailed(id, OpenFailure::Relayed), 0),
    ];
    for (event, tried) in out {
        let (mut plan, orders) = Plan::start(16, &replicas(2, 4), one_stream(10));
        let [first] = opens(&orders, [0]);
        let event = event(first);
        let text = format!("{event:?}");
        if matches!(event, Event::AskFailed(..)) {
            plan.opened(START, first);
        }
        let orders = plan.0.on(event, START);
        let [second] = opens(&orders, [1]);
        let orders = plan.opened(START, second);
        assert_eq!(asks(&orders), [(second, 0..16)], "after {text}");
        let orders = plan.fails(START, second, AskError::Unavailable);
        assert_eq!(orders, unavailable(tried + 1), "after {text}");
    }
}

#[test]
fn a_fault_puts_the_replica_out_at_once_with_all_its_streams() {
    for fault in [
        AnswerFault::NotUnderstood,
        AnswerFault::BadRange,
        AnswerFault::UnknownCode(5),
        AnswerFault::WrongBlock(18),
    ] {
        let settings = DownloadSettings {
            retry_limit: 10,
            ..DownloadSettings::default()
        };
        let (mut plan, orders) = Plan::start(48, &replicas(2, 1), settings);
        let [bad, good] = opens(&orders, [0, 1]);
        plan.opened(START, bad);
        plan.opened(START, good);
        let orders = plan.blocks(seconds(1), bad, 16);
        assert_eq!(asks(&orders), [(bad, 32..48)]);
        plan.blocks(seconds(2), bad, 2);

        // The two good blocks of the piece stay.
        let orders = plan.fails(seconds(3), bad, AskError::Fault(fault));
        assert_eq!(orders, [], "{fault:?}");
        let orders = plan.blocks(seconds(4), good, 16);
        assert_eq!(asks(&orders), [(good, 34..48)], "the rest after {fault:?}");
        opens(&orders, []);
        let orders = plan.blocks(seconds(5), good, 14);
        assert_eq!(orders, [Order::End(End::Whole)], "{fault:?}");
    }

    // Four streams of one replica: one lies, one has a block at the sink, and two
    // read.
    let settings = DownloadSettings::default();
    let (mut plan, first) = one_replica(1000, settings);
    let orders = plan.blocks(seconds(1), first, 16);
    let streams = opens(&orders, [0, 0, 0]);
    for stream in streams {
        plan.opened(seconds(1), stream);
    }
    let [lies, writes, reads] = streams;
    assert_eq!(plan.0.on(Event::Verified(writes), seconds(2)), []);
    let wrong = AskError::Fault(AnswerFault::WrongBlock(32));
    let orders = plan.fails(seconds(3), lies, wrong);
    let mut closed = [first, reads];
    closed.sort();
    let expected = closed.map(Order::Close);
    assert!(
        orders.iter().all(|order| expected.contains(order)),
        "{orders:?}"
    );
    assert_eq!(closes(&orders), closed);
    // It was the last replica: the good block is kept, and then it is over.
    let orders = plan.0.on(Event::Kept(writes), seconds(4));
    assert_eq!(orders.last(), Some(&unavailable(1)[0]));
}

#[test]
fn busy_is_a_failed_try_with_a_pause() {
    let (mut plan, stream) = one_replica(16, one_stream(2));
    let busy = || AskError::Busy { ended: false };
    assert_eq!(plan.fails(seconds(1), stream, busy()), []);
    let stream = opens_at(&mut plan, 11);
    let orders = plan.opened(seconds(11), stream);
    assert_eq!(asks(&orders), [(stream, 0..16)], "the piece came back");
    let orders = plan.fails(seconds(11), stream, busy());
    assert_eq!(orders, unavailable(1), "the second try in a row");

    // Also on a stream that had a whole range: the node says it itself.
    let (mut plan, stream) = one_replica(32, one_stream(1));
    plan.blocks(seconds(1), stream, 16);
    let orders = plan.fails(seconds(2), stream, busy());
    assert_eq!(orders, unavailable(1));
}

#[test]
fn silence_and_a_broken_stream_are_failed_tries_with_a_pause() {
    let ends: [fn(StreamId) -> Event; 5] = [
        |id| Event::AskFailed(id, AskError::TimedOut),
        |id| Event::AskFailed(id, AskError::Busy { ended: true }),
        |id| Event::AskFailed(id, interrupted()),
        |id| Event::OpenFailed(id, OpenFailure::TimedOut),
        |id| Event::OpenFailed(id, OpenFailure::Failed),
    ];
    for end in ends {
        let (mut plan, orders) = Plan::start(16, &replicas(1, 4), one_stream(2));
        let mut stream = opens(&orders, [0])[0];
        for (now, expected) in [(1, vec![]), (11, unavailable(1))] {
            let event = end(stream);
            let text = format!("{event:?}");
            if matches!(event, Event::AskFailed(..)) {
                let orders = plan.opened(seconds(now), stream);
                assert_eq!(asks(&orders), [(stream, 0..16)], "before {text}");
            }
            assert_eq!(plan.0.on(event, seconds(now)), expected, "{text}");
            if now == 1 {
                stream = opens_at(&mut plan, 11);
            }
        }
    }
}

#[test]
fn an_end_after_a_whole_range_is_no_failed_try() {
    // The other end of a path that did its work may also be silent.
    let ends: [fn() -> AskError; 3] = [
        || AskError::Busy { ended: true },
        interrupted,
        || AskError::TimedOut,
    ];
    for end in ends {
        // One failed try would put the replica out.
        let (mut plan, stream) = one_replica(48, one_stream(1));
        plan.blocks(seconds(1), stream, 18);
        let orders = plan.fails(seconds(2), stream, end());
        let [next] = opens(&orders, [0]);
        let orders = plan.opened(seconds(2), next);
        assert_eq!(asks(&orders), [(next, 18..32)], "after {:?}", end());
        // The new stream has no whole range behind it.
        let orders = plan.fails(seconds(3), next, end());
        assert_eq!(orders, unavailable(1), "after {:?}", end());
    }
}

#[test]
fn no_place_of_our_own_is_only_a_pause() {
    let (mut plan, orders) = Plan::start(16, &replicas(1, 4), one_stream(1));
    let [mut stream] = opens(&orders, [0]);
    for now in [0, 10, 20] {
        let full = Event::OpenFailed(stream, OpenFailure::ConnectionFull);
        assert_eq!(plan.0.on(full, seconds(now)), []);
        stream = opens_at(&mut plan, now + 10);
    }
}

#[test]
fn a_replica_is_out_after_its_last_failed_try_in_a_row() {
    let (mut plan, mut stream) = one_replica(16, DownloadSettings::default());
    for now in [10, 30] {
        assert_eq!(plan.fails(seconds(now), stream, AskError::TimedOut), []);
        stream = opens_at(&mut plan, now + 10);
        plan.opened(seconds(now + 10), stream);
    }
    let orders = plan.fails(seconds(50), stream, AskError::TimedOut);
    assert_eq!(orders, unavailable(1), "the third try in a row");
}

#[test]
fn a_slow_range_moves_to_a_free_replica_and_the_slow_one_keeps_one_stream() {
    let settings = DownloadSettings {
        streams_in_all: 3,
        ..DownloadSettings::default()
    };
    let (mut plan, orders) = Plan::start(80, &replicas(2, 4), settings);
    let [slow, good] = opens(&orders, [0, 1]);
    plan.opened(START, slow);
    plan.opened(START, good);
    // The slow replica may have four streams, and gets no second one.
    let orders = plan.blocks(seconds(1), slow, 16);
    let [refused] = opens(&orders, [0]);
    assert_eq!(asks(&orders), [(slow, 32..48)]);
    let orders = plan.blocks(seconds(2), good, 16);
    assert_eq!(asks(&orders), [(good, 48..64)]);
    let full = Event::OpenFailed(refused, OpenFailure::ConnectionFull);
    let [second] = opens(&plan.0.on(full, seconds(2)), [1]);
    let orders = plan.opened(seconds(2), second);
    assert_eq!(asks(&orders), [(second, 64..80)]);
    plan.blocks(seconds(3), slow, 1);

    // Its range runs for 30 seconds.
    let orders = plan.time(seconds(31));
    assert_eq!(closes(&orders), [slow]);
    let [third] = opens(&orders, [1]);
    let orders = plan.opened(seconds(31), third);
    assert_eq!(asks(&orders), [(third, 33..48)]);

    // The good replica turns bad. Three pieces wait, and the slow one, which had
    // no failed try, gets one stream at once and no more.
    let wrong = AskError::Fault(AnswerFault::WrongBlock(48));
    let orders = plan.fails(seconds(32), good, wrong);
    assert_eq!(closes(&orders), [second, third]);
    opens(&orders, [0]);
}

#[test]
fn the_last_replica_that_is_out_ends_the_download() {
    let settings = DownloadSettings::default();
    let (mut plan, orders) = Plan::start(48, &replicas(3, 4), settings);
    let [first, second, third] = opens(&orders, [0, 1, 2]);
    for stream in [first, second, third] {
        plan.opened(START, stream);
    }
    assert_eq!(plan.fails(START, first, AskError::Unavailable), []);
    let wrong = AskError::Fault(AnswerFault::WrongBlock(16));
    assert_eq!(plan.fails(START, third, wrong), []);
    let orders = plan.fails(START, second, AskError::Unavailable);
    assert_eq!(orders, unavailable(3));

    // Nobody to ask at all.
    let (_, orders) = Plan::start(48, &[], settings);
    assert_eq!(orders, unavailable(0));
    let (_, orders) = Plan::start(48, &replicas(2, 0), settings);
    assert_eq!(orders, unavailable(0), "sources that carry no stream");
}

#[test]
fn a_time_without_any_block_ends_the_download() {
    let settings = DownloadSettings {
        retry_limit: 10,
        retry_pause: seconds(60),
        give_up_after: seconds(100),
        ..DownloadSettings::default()
    };
    let (mut plan, stream) = one_replica(16, settings);
    // The block comes after 10 seconds, and the sink takes 5 more.
    assert_eq!(plan.0.on(Event::Verified(stream), seconds(10)), []);
    assert_eq!(plan.0.on(Event::Kept(stream), seconds(15)), []);
    assert_eq!(plan.fails(seconds(45), stream, AskError::TimedOut), []);
    let stream = opens_at(&mut plan, 105);
    plan.opened(seconds(105), stream);
    assert_eq!(plan.0.next_time(), Some(seconds(115)));
    assert_eq!(plan.time(just_before(seconds(115))), []);
    assert_eq!(plan.time(seconds(115)), unavailable(1));

    // A sink that works on a block holds the time.
    let (mut plan, orders) = Plan::start(48, &replicas(1, 2), settings);
    let [first] = opens(&orders, [0]);
    plan.opened(START, first);
    let orders = plan.blocks(START, first, 16);
    let [second] = opens(&orders, [0]);
    plan.opened(START, second);
    assert_eq!(plan.0.on(Event::Verified(first), seconds(1)), []);
    assert_eq!(plan.fails(seconds(10), second, AskError::TimedOut), []);
    for now in [101, 110, 400] {
        let orders = plan.time(seconds(now));
        assert!(
            !orders.contains(&unavailable(1)[0]),
            "{orders:?} at {now} s"
        );
    }
    let orders = plan.0.on(Event::Kept(first), seconds(401));
    assert!(!orders.contains(&unavailable(1)[0]), "{orders:?}");
}

#[test]
fn the_last_block_at_the_sink_ends_the_download() {
    let settings = DownloadSettings::default();
    let (mut plan, orders) = Plan::start(17, &replicas(2, 4), settings);
    let [long, short] = opens(&orders, [0, 1]);
    plan.opened(START, long);
    let orders = plan.opened(START, short);
    assert_eq!(asks(&orders), [(short, 16..17)]);
    let orders = plan.blocks(seconds(1), short, 1);
    assert_eq!(orders, [Order::Close(short)], "nothing is left for it");
    assert_eq!(plan.blocks(seconds(2), long, 15), []);
    assert_eq!(plan.0.on(Event::Verified(long), seconds(3)), []);
    let orders = plan.0.on(Event::Kept(long), seconds(4));
    assert_eq!(orders, [Order::End(End::Whole)]);
}

#[test]
fn a_replica_that_is_out_stays_out_when_a_stream_of_it_does_not_open() {
    let (mut plan, first) = one_replica(1000, DownloadSettings::default());
    let orders = plan.blocks(START, first, 16);
    opens(&orders, [0, 0, 0]);
    for now in [29, 58, 87, 116] {
        assert_eq!(plan.blocks(seconds(now), first, 1), []);
    }
    // The three streams reach their time to open at this moment too.
    let wrong = AskError::Fault(AnswerFault::WrongBlock(20));
    assert_eq!(plan.fails(seconds(120), first, wrong), unavailable(1));
}
