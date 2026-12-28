// SPDX-License-Identifier: AGPL-3.0-only
//! When a download gives up.

use super::{
    super::super::{AnswerTimeouts, AskError, DownloadSettings},
    End, START, interval, object, replicas, seconds,
    world::{Report, Waiting, Waits, World},
};
use crate::bulk::OpenFailure;

/// One stream for all replicas, so their tries come one after the other: each
/// 30 seconds, where the download gives up after 100.
fn settings() -> DownloadSettings {
    let timeouts = AnswerTimeouts::new(seconds(30), seconds(30));
    DownloadSettings {
        streams_in_all: 1,
        retry_limit: 10,
        give_up_after: seconds(100),
        timeouts: timeouts.expect("timeouts in their ranges"),
        ..DownloadSettings::default()
    }
}

/// One range from `count` replicas, of which the one in place `honest` serves a
/// block each second and the others are silent.
fn from_one_honest(count: u8, honest: Option<usize>) -> Report {
    let script = |waiting: Waiting| match waiting.waits {
        Waits::Block { .. } if Some(waiting.source) == honest => (seconds(1), waiting.comes()),
        Waits::Block { .. } => waiting.silent(&settings()),
        Waits::Open | Waits::Sink => (START, waiting.comes()),
    };
    let wanted = interval(0..16);
    World::new(
        &object(16, 16),
        &wanted,
        &replicas(count, 4),
        settings(),
        script,
    )
    .run()
}

#[test]
fn giving_up_waits_until_every_replica_that_is_left_had_a_try() {
    // The time to give up is over long before the last replica has its try.
    let report = from_one_honest(13, Some(12));
    assert_eq!((report.end, report.time), (End::Whole, seconds(376)));
    let asked: Vec<_> = report.asked.iter().map(|(_, source, _)| *source).collect();
    assert_eq!(asked, Vec::from_iter(0..13), "each replica once");

    // With nobody honest it ends with the last try, not after ten for each.
    let report = from_one_honest(13, None);
    let end = End::Unavailable { holders_asked: 13 };
    assert_eq!((report.end, report.time), (end, seconds(390)));

    // Streams that this end refuses itself are no failed tries, and still no
    // reason to go on for ever.
    let script = |waiting: Waiting| {
        let full = waiting.fails(OpenFailure::ConnectionFull, AskError::TimedOut);
        (START, full)
    };
    let wanted = interval(0..16);
    let world = World::new(
        &object(16, 16),
        &wanted,
        &replicas(2, 4),
        settings(),
        script,
    );
    let report = world.run();
    let end = End::Unavailable { holders_asked: 0 };
    assert_eq!((report.end, report.time), (end, seconds(100)));
}
