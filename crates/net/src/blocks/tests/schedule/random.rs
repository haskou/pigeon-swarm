// SPDX-License-Identifier: AGPL-3.0-only
//! Many downloads with random limits, holes, replicas and events. The checks are
//! those of [`World`] after every event, and that each download ends.

use std::{
    hash::{DefaultHasher, Hash as _, Hasher as _},
    ops::Range,
    time::Duration,
};

use super::{
    super::super::{AnswerFault, AnswerTimeouts, AskError, DownloadSettings, schedule::Source},
    End, object, peer, seconds,
    world::{Waiting, Waits, World},
};
use crate::bulk::OpenFailure;

/// Numbers that follow from a seed: the hashes of a counter.
struct Numbers {
    seed: u64,
    drawn: u64,
}

impl Numbers {
    /// A number from `least` to `most`.
    fn between(&mut self, least: u64, most: u64) -> u64 {
        self.drawn += 1;
        // `new` has fixed keys, so a failing seed fails again.
        let mut hasher = DefaultHasher::new();
        (self.seed, self.drawn).hash(&mut hasher);
        least + hasher.finish() % (most - least + 1)
    }

    fn place(&mut self, least: usize, most: usize) -> usize {
        let number = self.between(least as u64, most as u64);
        usize::try_from(number).expect("a small number")
    }

    fn time(&mut self, most: Duration) -> Duration {
        let most = u64::try_from(most.as_millis()).expect("a short time");
        Duration::from_millis(self.between(0, most))
    }

    fn settings(&mut self) -> DownloadSettings {
        let timeouts =
            AnswerTimeouts::new(seconds(self.between(5, 30)), seconds(self.between(10, 99)));
        DownloadSettings {
            range_blocks: u8::try_from(self.between(1, 64)).expect("a byte"),
            connections_per_replica: self.place(1, 2),
            streams_in_all: self.place(1, 64),
            retry_limit: u32::try_from(self.between(1, 10)).expect("a small number"),
            retry_pause: seconds(self.between(1, 60)),
            give_up_after: seconds(self.between(100, 600)),
            timeouts: timeouts.expect("timeouts in their ranges"),
        }
    }

    /// One to eight sources of one to six replicas.
    fn sources(&mut self) -> Vec<Source> {
        let count = self.place(1, 8);
        let mut sources = Vec::new();
        for _ in 0..count {
            let name = u8::try_from(self.between(1, 6)).expect("a byte");
            sources.push(Source {
                peer: peer(name),
                streams: self.place(0, 5),
            });
        }
        sources
    }

    /// Intervals of blocks with holes between some of them, in 300 blocks.
    fn wanted(&mut self) -> Vec<Range<u64>> {
        let mut wanted = Vec::new();
        let mut start = self.between(0, 20);
        while start < 300 {
            let end = 300.min(start + self.between(1, 90));
            wanted.push(start..end);
            start = end + self.between(0, 30);
        }
        wanted
    }

    /// What comes for a stream: trouble in about `trouble` of 100 cases.
    fn next(
        &mut self,
        waiting: Waiting,
        settings: &DownloadSettings,
        trouble: u64,
    ) -> (Duration, super::Event) {
        let most = match waiting.waits {
            Waits::Open => seconds(20),
            Waits::Block { first: true, .. } => settings.timeouts.first_byte(),
            Waits::Block { first: false, .. } => settings.timeouts.block(),
            Waits::Sink => seconds(3),
        };
        let time = self.time(most);
        if waiting.waits == Waits::Sink || self.between(1, 100) > trouble {
            return (time, waiting.comes());
        }
        let (open, ask) = match self.between(0, 7) {
            0 => return waiting.silent(settings),
            1 => (OpenFailure::Relayed, AskError::Unavailable),
            2 => (
                OpenFailure::Unsupported,
                AskError::Fault(AnswerFault::NotUnderstood),
            ),
            3 | 4 => (OpenFailure::ConnectionFull, AskError::Busy { ended: false }),
            5 => (OpenFailure::Failed, AskError::Busy { ended: true }),
            _ => {
                let error = std::io::ErrorKind::ConnectionReset.into();
                (OpenFailure::Failed, AskError::Interrupted(error))
            }
        };
        (time, waiting.fails(open, ask))
    }
}

#[test]
fn every_random_download_ends_inside_its_caps_and_asks_for_no_block_twice() {
    let object = object(16, 300);
    let (mut whole, mut unavailable) = (0, 0);
    for seed in 0..600 {
        let mut numbers = Numbers { seed, drawn: 0 };
        let settings = numbers.settings();
        let (sources, wanted) = (numbers.sources(), numbers.wanted());
        let trouble = [0, 2, 10, 60][numbers.place(0, 3)];
        let script = |waiting: Waiting| numbers.next(waiting, &settings, trouble);
        let report = World::new(&object, &wanted, &sources, settings, script).run();
        match report.end {
            End::Whole => whole += 1,
            End::Unavailable { .. } => unavailable += 1,
        }
        let is_used = |(place, source): (usize, &Source)| {
            let same = sources[..place]
                .iter()
                .filter(|one| one.peer == source.peer && one.streams > 0);
            source.streams > 0 && same.count() < settings.connections_per_replica
        };
        if trouble == 0 && sources.iter().enumerate().any(is_used) {
            assert_eq!(report.end, End::Whole, "seed {seed} without any trouble");
        }
    }
    // Both ends are there often, so the checks saw both.
    assert!(
        whole > 100 && unavailable > 100,
        "{whole} and {unavailable}"
    );
}
