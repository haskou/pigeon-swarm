// SPDX-License-Identifier: AGPL-3.0-only
//! The end of a download, where a slow replica holds the last ranges.

use super::{
    super::super::{AskError, DownloadSettings, schedule::Event},
    End, Plan, START, asks, closes, interval, just_before, object, opens, replicas, seconds,
    world::{Waiting, Waits, World},
};

#[test]
fn a_slow_range_is_cut_only_when_nothing_waits_and_after_30_seconds() {
    let settings = DownloadSettings::default();

    // To the second, and only with a block of the range there.
    let (mut plan, orders) = Plan::start(16, &replicas(2, 4), settings);
    let [slow] = opens(&orders, [0]);
    plan.opened(START, slow);
    plan.blocks(seconds(20), slow, 1);
    assert_eq!(plan.0.next_time(), Some(seconds(30)));
    assert_eq!(plan.time(just_before(seconds(30))), []);
    let orders = plan.time(seconds(30));
    assert_eq!(closes(&orders), [slow]);
    let [next] = opens(&orders, [1]);
    assert_eq!(asks(&plan.opened(seconds(30), next)), [(next, 1..16)]);

    // Without a block nothing is gained by a cut: the first block is waited for.
    let (mut plan, orders) = Plan::start(16, &replicas(2, 4), settings);
    let [slow] = opens(&orders, [0]);
    plan.opened(START, slow);
    assert_eq!(plan.time(seconds(30)), [], "a cut without a block");
    let orders = plan.blocks(seconds(35), slow, 1);
    assert_eq!(closes(&orders), [slow]);
    opens(&orders, [1]);

    // The time of the sink is not the time of the replica.
    let (mut plan, orders) = Plan::start(16, &replicas(2, 4), settings);
    let [slow] = opens(&orders, [0]);
    plan.opened(START, slow);
    assert_eq!(plan.0.on(Event::Verified(slow), seconds(10)), []);
    assert_eq!(plan.time(seconds(30)), [], "a cut during a write");
    assert_eq!(plan.0.on(Event::Kept(slow), seconds(40)), []);
    assert_eq!(plan.time(just_before(seconds(60))), []);
    assert_eq!(closes(&plan.time(seconds(60))), [slow]);

    // Another piece waits for the only stream.
    let one_stream = DownloadSettings {
        streams_in_all: 1,
        ..settings
    };
    let (mut plan, orders) = Plan::start(32, &replicas(2, 4), one_stream);
    let [slow] = opens(&orders, [0]);
    plan.opened(START, slow);
    plan.blocks(seconds(5), slow, 1);
    for now in [30, 60, 90] {
        assert_eq!(plan.time(seconds(now)), [], "a piece waits, {now} s");
    }

    // The other replica failed since its last block, or there is none.
    let (mut plan, orders) = Plan::start(32, &replicas(2, 1), settings);
    let [slow, silent] = opens(&orders, [0, 1]);
    plan.opened(START, slow);
    plan.opened(START, silent);
    assert_eq!(plan.fails(seconds(10), silent, AskError::TimedOut), []);
    let orders = plan.blocks(seconds(11), slow, 16);
    assert_eq!(asks(&orders), [(slow, 16..32)]);
    plan.blocks(seconds(12), slow, 1);
    for now in [20, 41, 60] {
        assert_eq!(plan.time(seconds(now)), [], "a failed replica, {now} s");
    }
    let (mut plan, orders) = Plan::start(16, &replicas(1, 4), settings);
    let [slow] = opens(&orders, [0]);
    plan.opened(START, slow);
    plan.blocks(seconds(5), slow, 1);
    assert_eq!(plan.time(seconds(30)), [], "a cut with nobody else");
}

#[test]
fn two_slow_replicas_pass_a_range_on_and_finish() {
    // A block takes 29 seconds. Every 30 seconds the rest changes its replica.
    let script = |waiting: Waiting| {
        let time = match waiting.waits {
            Waits::Block { .. } => seconds(29),
            Waits::Open | Waits::Sink => START,
        };
        (time, waiting.comes())
    };
    let settings = DownloadSettings::default();
    let wanted = interval(0..16);
    let report = World::new(&object(16, 16), &wanted, &replicas(2, 4), settings, script).run();
    assert_eq!((report.end, report.time), (End::Whole, seconds(479)));
    let expected: Vec<_> = (0..16)
        .map(|block| (seconds(30 * block), usize::from(block % 2 == 1), block..16))
        .collect();
    assert_eq!(report.asked, expected);
}

#[test]
fn a_cut_range_does_not_go_back_to_its_slow_replica() {
    let settings = DownloadSettings::default();
    let (mut plan, orders) = Plan::start(50, &replicas(2, 2), settings);
    let [slow, good] = opens(&orders, [0, 1]);
    plan.opened(START, slow);
    plan.opened(START, good);
    // The slow replica opens a second stream for the last two pieces, and both
    // are gone before that stream is there.
    let orders = plan.blocks(seconds(1), slow, 16);
    assert_eq!(asks(&orders), [(slow, 32..48)]);
    let [late] = opens(&orders, [0]);
    let orders = plan.blocks(seconds(1), good, 16);
    assert_eq!(asks(&orders), [(good, 48..50)]);
    plan.blocks(seconds(2), slow, 1);
    let orders = plan.blocks(seconds(3), good, 2);
    assert_eq!(closes(&orders), [good], "nothing is left for it");

    let orders = plan.time(seconds(31));
    assert_eq!(closes(&orders), [slow, late]);
    let [next] = opens(&orders, [1]);
    let orders = plan.opened(seconds(32), next);
    assert_eq!(asks(&orders), [(next, 33..48)]);
}

#[test]
fn a_cut_opens_no_stream_beside_one_that_opens_already() {
    let settings = DownloadSettings::default();
    let (mut plan, orders) = Plan::start(50, &replicas(2, 3), settings);
    let [slow, good] = opens(&orders, [0, 1]);
    plan.opened(START, slow);
    plan.opened(START, good);
    // The good replica opens a second stream, and takes the last piece on its
    // first one.
    let orders = plan.blocks(seconds(1), good, 16);
    assert_eq!(asks(&orders), [(good, 32..48)]);
    let [late] = opens(&orders, [1]);
    plan.blocks(seconds(2), slow, 1);
    let orders = plan.blocks(seconds(3), good, 16);
    assert_eq!(asks(&orders), [(good, 48..50)]);
    plan.blocks(seconds(4), good, 2);

    let orders = plan.time(seconds(30));
    assert_eq!(closes(&orders), [slow]);
    opens(&orders, []);
    let orders = plan.opened(seconds(31), late);
    assert_eq!(asks(&orders), [(late, 1..16)]);
}
