// SPDX-License-Identifier: AGPL-3.0-only
//! What two apps carried through one relay: how many connections were open at
//! once, how long an open one was quiet, and every byte, both ways.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::support::relay::Tap;

/// One connection.
struct Line {
    /// When it opened, or carried its last byte in either direction.
    last: Instant,
    open: bool,
    /// The bytes to the node, and the bytes back.
    onward: Vec<u8>,
    back: Vec<u8>,
}

#[derive(Default)]
struct Seen {
    lines: BTreeMap<usize, Line>,
    peak: usize,
    longest_gap: Duration,
}

impl Seen {
    fn open(&self) -> usize {
        self.lines.values().filter(|line| line.open).count()
    }

    /// Counts the quiet time of the connection `number` up to `now`.
    fn count_gap(&mut self, number: usize, now: Instant) {
        if let Some(line) = self.lines.get_mut(&number) {
            self.longest_gap = self.longest_gap.max(now - line.last);
            line.last = now;
        }
    }
}

/// Hears a relay from its first connection to its last.
#[derive(Default)]
pub struct Recorder(Mutex<Seen>);

impl Recorder {
    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The most connections that were open at the same time.
    pub fn peak(&self) -> usize {
        self.seen().peak
    }

    /// How many connections are open now.
    pub fn open(&self) -> usize {
        self.seen().open()
    }

    /// The longest time an open connection carried nothing in either direction,
    /// with the time from its last byte to now, or to its end.
    pub fn longest_gap(&self) -> Duration {
        let mut seen = self.seen();
        let open: Vec<usize> = seen
            .lines
            .iter()
            .filter(|(_, line)| line.open)
            .map(|(number, _)| *number)
            .collect();
        let now = Instant::now();
        for number in open {
            seen.count_gap(number, now);
        }
        seen.longest_gap
    }

    /// Every byte carried so far, one direction of one connection after the
    /// other.
    pub fn capture(&self) -> Vec<u8> {
        let seen = self.seen();
        let ways = seen
            .lines
            .values()
            .flat_map(|line| [&line.onward, &line.back]);
        ways.flatten().copied().collect()
    }
}

impl Tap for Recorder {
    fn opened(&self, number: usize) {
        let mut seen = self.seen();
        let line = Line {
            last: Instant::now(),
            open: true,
            onward: Vec::new(),
            back: Vec::new(),
        };
        seen.lines.insert(number, line);
        seen.peak = seen.peak.max(seen.open());
    }

    fn carried(&self, number: usize, onward: bool, bytes: &[u8]) {
        let mut seen = self.seen();
        seen.count_gap(number, Instant::now());
        if let Some(line) = seen.lines.get_mut(&number) {
            let way = if onward {
                &mut line.onward
            } else {
                &mut line.back
            };
            way.extend_from_slice(bytes);
        }
    }

    fn closed(&self, number: usize) {
        let mut seen = self.seen();
        seen.count_gap(number, Instant::now());
        if let Some(line) = seen.lines.get_mut(&number) {
            line.open = false;
        }
    }
}

#[test]
fn the_recorder_counts_open_connections_and_the_quiet_time_with_its_tail() {
    let recorder = Recorder::default();
    recorder.opened(1);
    recorder.opened(2);
    recorder.carried(1, true, b"to");
    recorder.closed(1);
    recorder.opened(3);
    recorder.carried(3, false, b"back");
    assert_eq!(recorder.peak(), 2);
    assert_eq!(recorder.open(), 2);
    assert_eq!(recorder.capture(), b"toback");
    // The connection 2 carried nothing and is still open.
    std::thread::sleep(Duration::from_millis(30));
    assert!(recorder.longest_gap() >= Duration::from_millis(30));
}
