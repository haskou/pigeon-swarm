// SPDX-License-Identifier: AGPL-3.0-only
//! The late rule of the retired prekeys (ADR 0014 section 2.6.1): a retired key whose stamp is 60
//! days old goes whatever the reads of the device proved, after a day of tries. The rule for a
//! device that read its queues to the end is the caller's; this one bounds what a node, a sender
//! or a removal can hold back.
//!
//! - **Late** is [`LATE_DELAY`] after the time at which the key is due, so [`due_time_of`] turns a
//!   time into the one at which a key late then was due.
//! - **The note** `prekeys.late-wipe.v1`: `u8 format (1) || u64 BE` Unix milliseconds, 9 bytes, the
//!   time at which an attempt first found a late key. Public data. Bytes of any other form are
//!   [`LateNote::Unreadable`], which counts as old: it can only release the wipe.
//! - **The steps** are the rows L1 to L4 of [`late_step`]. A wipe takes only the keys that were
//!   late at the noted time, so a key that got late after it has its own day.
#![deny(clippy::wildcard_enum_match_arm)] // state table: list every variant, no `_`

use std::time::Duration;

use pigeon_proto::intro::MAX_INTRO_EXPIRY_DAYS;

use crate::{
    record::{RecordReader, RecordWriter},
    schedule::period_elapsed,
    time::{duration_ms, seconds_of},
};

/// The layout version byte.
const FORMAT: u8 = 1;

/// The length of the record: the format byte and the time.
const RECORD_BYTES: usize = 9;

/// How long after the end of its grace a retired key is late: the longest expiry of an intro
/// queue, after which every blob that reached one within the grace has expired.
pub const LATE_DELAY: Duration = Duration::from_hours(MAX_INTRO_EXPIRY_DAYS as u64 * 24);

/// How often an open profile checks the wipes of its retired keys, and the age from which a note
/// counts: a day of tries to read the queues.
pub const CHECK_PERIOD: Duration = Duration::from_hours(24);

/// The time (Unix milliseconds) at which a key that is late since `at` was due, `None` when no key
/// can be late at `at`.
#[must_use]
pub fn due_time_of(at: u64) -> Option<u64> {
    at.checked_sub(duration_ms(LATE_DELAY))
}

/// What the profile noted of its late keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LateNote {
    /// No record: no attempt found a late key.
    Absent,
    /// An attempt at this time (Unix milliseconds) found one.
    At(u64),
    /// A record that this module does not write.
    Unreadable,
}

impl LateNote {
    /// Reads the stored record, `None` for a profile without one.
    #[must_use]
    pub fn read(record: Option<&[u8]>) -> Self {
        let Some(record) = record else {
            return Self::Absent;
        };
        RecordReader::open_exact(record, FORMAT, RECORD_BYTES)
            .and_then(|mut reader| reader.u64())
            .map_or(Self::Unreadable, Self::At)
    }

    /// The record of a note made at `at` (Unix milliseconds).
    #[must_use]
    pub fn record_at(at: u64) -> Vec<u8> {
        let mut record = RecordWriter::new(FORMAT);
        record.put_u64(at);
        record.finish()
    }

    /// The time at which a key must have been late to go with this note: the noted one, or `now`
    /// for a note that is later than `now` or that cannot be read. `None` without a note.
    #[must_use]
    pub fn judged_at(self, now: u64) -> Option<u64> {
        match self {
            Self::Absent => None,
            Self::At(noted) => Some(noted.min(now)),
            Self::Unreadable => Some(now),
        }
    }
}

/// How many retired keys are late, the pair counting as one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LateKeys {
    /// The keys that are late now.
    pub now: usize,
    /// Those of them that were late at the time [`LateNote::judged_at`] gives.
    pub at_note: usize,
}

/// What an attempt does about the late keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LateStep {
    /// Nothing.
    Leave,
    /// Delete the note: no key is late.
    Forget,
    /// Write the first note, at the time of the attempt; wipe nothing.
    Note,
    /// Change the note first, then wipe every key that was late at `late_at`.
    Wipe {
        /// The time (Unix milliseconds) at which the wiped keys were late.
        late_at: u64,
        /// The note is written again at the time of the attempt, for a key that got late after
        /// `late_at`; otherwise it is deleted.
        note_again: bool,
    },
}

/// The step of an attempt at `now` (Unix milliseconds) that found `late` keys and `note`:
/// - L1, no late key: the note goes, if there is one;
/// - L2, a late key and no note: the note is written;
/// - L3, a note of less than [`CHECK_PERIOD`] ago: nothing yet;
/// - L4, an older note, one later than `now` or an unreadable one: the wipe.
#[must_use]
pub fn late_step(late: LateKeys, note: LateNote, now: u64) -> LateStep {
    let Some(late_at) = note.judged_at(now) else {
        return if late.now == 0 {
            LateStep::Leave
        } else {
            LateStep::Note
        };
    };
    if late.now == 0 {
        return LateStep::Forget;
    }
    let is_old = match note {
        LateNote::At(noted) if noted <= now => {
            period_elapsed(Some(seconds_of(noted)), seconds_of(now), CHECK_PERIOD)
        }
        LateNote::Absent | LateNote::At(_) | LateNote::Unreadable => true,
    };
    if is_old {
        LateStep::Wipe {
            late_at,
            note_again: late.now > late.at_note,
        }
    } else {
        LateStep::Leave
    }
}

#[cfg(test)]
mod tests;
