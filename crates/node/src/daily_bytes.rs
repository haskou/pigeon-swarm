// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes that one instance gives in 24 hours: those that a forwarder passes on (ADR 0040
//! section 3, [`DailyBytes`]) and those of the objects that it serves (ADR 0009 section 2.10,
//! [`ServedBytes`]).
//!
//! Every bucket is full at start and refills evenly in 24 hours. A table of buckets has at most
//! 4 096 entries, for each level of the source prefixes and for the peers; the entry that has
//! used the fewest bytes leaves first.

use std::{collections::HashMap, convert::Infallible, time::Instant};

use libp2p::PeerId;
use pigeon_net::forwarding::DAY_ENTRIES;

use crate::connection_gate::{Level, LevelCaps, SourceKeys, SourceLevels, has_key};

mod served;

pub(crate) use served::{Payer, ServedBytes, ServedRequest};

/// Nanoseconds in 24 hours, which is also the units of one byte: with as many units
/// gained in a nanosecond as the bucket holds bytes, it refills in 24 hours and no
/// part of a byte is lost.
const UNITS_OF_A_BYTE: u128 = 24 * 60 * 60 * 1_000_000_000;

/// What one key has used of its bytes: `used` units at the moment `at`. How many bytes
/// the bucket holds is said at each call, because it follows from the key.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    used: u128,
    at: Instant,
}

impl Bucket {
    /// A full bucket.
    const fn full(now: Instant) -> Self {
        Self { used: 0, at: now }
    }

    /// The bucket at `now`. A clock that goes back refills nothing.
    fn refilled(self, holds: u64, now: Instant) -> Self {
        let gained = now.saturating_duration_since(self.at).as_nanos() * u128::from(holds);
        Self {
            used: self.used.saturating_sub(gained),
            at: self.at.max(now),
        }
    }

    /// The whole bytes that are left at `now`.
    fn left(self, holds: u64, now: Instant) -> u64 {
        let all = u128::from(holds) * UNITS_OF_A_BYTE;
        let left = all.saturating_sub(self.refilled(holds, now).used) / UNITS_OF_A_BYTE;
        // At most `holds`.
        u64::try_from(left).unwrap_or(holds)
    }

    /// The bucket after `bytes` more were taken at `now`.
    fn without(self, bytes: u64, holds: u64, now: Instant) -> Self {
        let mut bucket = self.refilled(holds, now);
        bucket.used += u128::from(bytes) * UNITS_OF_A_BYTE;
        bucket
    }
}

/// The bucket of the whole instance.
#[derive(Debug)]
struct Day {
    holds: u64,
    bucket: Bucket,
}

impl Day {
    const fn new(holds: u64, now: Instant) -> Self {
        Self {
            holds,
            bucket: Bucket::full(now),
        }
    }

    fn left(&self, now: Instant) -> u64 {
        self.bucket.left(self.holds, now)
    }

    fn charge(&mut self, bytes: u64, now: Instant) {
        self.bucket = self.bucket.without(bytes, self.holds, now);
    }
}

/// The buckets of the source prefixes, at the levels of the connection gate. `None` as a source
/// is one key that all its users share.
#[derive(Debug)]
struct SourceShares {
    holds: LevelCaps,
    buckets: SourceLevels<Option<Bucket>>,
}

impl SourceShares {
    fn new(of_a_source: u64, day: u64) -> Self {
        Self {
            holds: LevelCaps::from_share(of_a_source, Some(day)),
            buckets: SourceLevels::default(),
        }
    }

    /// The bytes that are left in the emptiest bucket of `source`.
    fn left(&self, source: Option<SourceKeys>, now: Instant) -> u64 {
        let mut left = u64::MAX;
        let Ok(()) = self.buckets.check::<Infallible>(source, |level, bucket| {
            let holds = self.holds.of(level);
            let of_the_level = bucket.map_or(holds, |bucket| bucket.left(holds, now));
            left = left.min(of_the_level);
            Ok(())
        });
        left
    }

    /// Takes `bytes` from every bucket that `source` counts in.
    fn charge(&mut self, source: Option<SourceKeys>, bytes: u64, now: Instant) {
        for level in Level::ALL {
            if has_key(source, level) && self.buckets.get_at(source, level).is_none() {
                self.make_room(level, now);
            }
        }
        let holds = self.holds;
        self.buckets.charge(source, |level, bucket| {
            let held = bucket.unwrap_or(Bucket::full(now));
            *bucket = Some(held.without(bytes, holds.of(level), now));
        });
    }

    /// Drops the entry that has used the fewest bytes when the table of `level` is full.
    fn make_room(&mut self, level: Level, now: Instant) {
        if self.buckets.entries()[level.index()] < DAY_ENTRIES {
            return;
        }
        let holds = self.holds.of(level);
        let used =
            |bucket: &Option<Bucket>| bucket.map_or(0, |bucket| bucket.refilled(holds, now).used);
        let mut least = u128::MAX;
        self.buckets.retain(|at, bucket| {
            if at == level {
                least = least.min(used(bucket));
            }
            true
        });
        let mut stays_full = true;
        self.buckets.retain(|at, bucket| {
            let leaves = stays_full && at == level && used(bucket) == least;
            stays_full &= !leaves;
            !leaves
        });
    }
}

/// The buckets of the peers. It has no `Debug`: that would print who asked.
struct PeerShares {
    holds: u64,
    buckets: HashMap<PeerId, Bucket>,
}

impl PeerShares {
    fn new(of_a_peer: u64) -> Self {
        Self {
            holds: of_a_peer,
            buckets: HashMap::new(),
        }
    }

    fn left(&self, peer: &PeerId, now: Instant) -> u64 {
        self.buckets
            .get(peer)
            .map_or(self.holds, |bucket| bucket.left(self.holds, now))
    }

    fn charge(&mut self, peer: PeerId, bytes: u64, now: Instant) {
        if !self.buckets.contains_key(&peer) {
            self.make_room(now);
        }
        let bucket = self.buckets.entry(peer).or_insert(Bucket::full(now));
        *bucket = bucket.without(bytes, self.holds, now);
    }

    /// Drops the entry that has used the fewest bytes when the table is full.
    fn make_room(&mut self, now: Instant) {
        if self.buckets.len() < DAY_ENTRIES {
            return;
        }
        let used = |bucket: &Bucket| bucket.refilled(self.holds, now).used;
        let least = self.buckets.iter().min_by_key(|(_, bucket)| used(bucket));
        if let Some(peer) = least.map(|(peer, _)| *peer) {
            self.buckets.remove(&peer);
        }
    }
}

/// The bytes that a forwarder passes on: one bucket for the instance and one for each source
/// prefix. What it gives may be a part of what was asked.
#[derive(Debug)]
pub struct DailyBytes {
    day: Day,
    sources: SourceShares,
}

impl DailyBytes {
    /// Full buckets: `day` bytes for the instance and `of_a_source` for one source
    /// prefix.
    #[must_use]
    pub fn new(day: u64, of_a_source: u64, now: Instant) -> Self {
        Self {
            day: Day::new(day, now),
            sources: SourceShares::new(of_a_source, day),
        }
    }

    /// Whether `source` may have one byte more at `now`.
    #[must_use]
    pub fn has_any(&self, source: Option<SourceKeys>, now: Instant) -> bool {
        self.left(source, now) > 0
    }

    /// Takes at most `wanted` bytes for `source` at `now` and returns how many it
    /// got. A byte is taken from every bucket that the source counts in. It may give fewer than
    /// `wanted`: only the returned number may be sent.
    #[must_use = "it may give fewer bytes than were asked"]
    pub fn take(&mut self, source: Option<SourceKeys>, wanted: u64, now: Instant) -> u64 {
        let taken = wanted.min(self.left(source, now));
        if taken == 0 {
            return 0;
        }
        self.day.charge(taken, now);
        self.sources.charge(source, taken, now);
        taken
    }

    /// How many source prefixes have an entry at the base level.
    #[must_use]
    pub fn sources(&self) -> usize {
        self.sources.buckets.entries()[Level::Base.index()]
    }

    /// The bytes that are left in the emptiest bucket of `source`.
    fn left(&self, source: Option<SourceKeys>, now: Instant) -> u64 {
        self.day.left(now).min(self.sources.left(source, now))
    }
}

#[cfg(test)]
mod tests;
