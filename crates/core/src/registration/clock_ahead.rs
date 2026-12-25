// SPDX-License-Identifier: AGPL-3.0-only
//! What a device does about a time of its own prekeys that is later than its clock (ADR 0014
//! section 2.6.1). Either that time was written under a clock that was ahead, or the clock is
//! behind now, and the device cannot tell which. So it notes when it first saw it and acts only
//! after [`LASTING`].
//!
//! - **The mark** `prekeys.clock-ahead.v1`: `u8 format (1) || u64 BE` Unix milliseconds, 9 bytes.
//!   Public data. A mark that is later than now or of any other form counts as new, never as old:
//!   it can only make the device wait longer. The note of the late rule
//!   ([`LateNote`](super::late_wipe::LateNote)) is read the other way round.
//! - **The steps** are the rows A0 to A4 of [`ahead_step`]. What acting means is the caller's: it
//!   sets such stamps to now, rotates a pair with such a creation time, and takes such a rotation
//!   time as past the silent bound.

use std::time::Duration;

use pigeon_crypto::prekeys::RETIRED_STATIC_PREKEY_GRACE;

use super::window::window_has_passed;
use crate::{
    record::{RecordReader, RecordWriter},
    time::duration_ms,
};

/// The layout version byte.
const FORMAT: u8 = 1;

/// The length of the record: the format byte and the time.
const RECORD_BYTES: usize = 9;

/// How long a time must have been later than the clock before the device acts on it: as long as a
/// retired key is kept, so a clock that is behind for less than that changes no stamp.
pub const LASTING: Duration = RETIRED_STATIC_PREKEY_GRACE;

/// Since when the profile knows of a time that is later than its clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AheadMark {
    /// No record: no look found one.
    Absent,
    /// A look at this time (Unix milliseconds) found one.
    At(u64),
    /// A record that this module does not write.
    Unreadable,
}

impl AheadMark {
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

    /// The record of a mark made at `at` (Unix milliseconds).
    #[must_use]
    pub fn record_at(at: u64) -> Vec<u8> {
        let mut record = RecordWriter::new(FORMAT);
        record.put_u64(at);
        record.finish()
    }
}

/// What a look does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AheadStep {
    /// Nothing.
    Leave,
    /// Delete the mark: no time is later than now.
    Forget,
    /// Write the mark, at the time of the look; change nothing else.
    Mark,
    /// Act on every time that is later than now. The mark stays.
    Act,
}

/// The step of a look at `now` (Unix milliseconds, `None` for a clock that gives no time) that
/// found `mark`, where `is_ahead` says whether any time is later than `now`:
/// - A0, no time: nothing;
/// - A1, nothing later than now: the mark goes, if there is one;
/// - A2, no mark, one later than now or an unreadable one: the mark is written;
/// - A3, a mark of less than [`LASTING`] ago: nothing yet;
/// - A4, an older mark: the device acts.
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub fn ahead_step(is_ahead: bool, mark: AheadMark, now: Option<u64>) -> AheadStep {
    let Some(now) = now else {
        return AheadStep::Leave;
    };
    if !is_ahead {
        return match mark {
            AheadMark::Absent => AheadStep::Leave,
            AheadMark::At(_) | AheadMark::Unreadable => AheadStep::Forget,
        };
    }
    match mark {
        AheadMark::At(marked) if window_has_passed(marked, now, duration_ms(LASTING)) => {
            AheadStep::Act
        }
        AheadMark::At(marked) if marked <= now => AheadStep::Leave,
        AheadMark::Absent | AheadMark::At(_) | AheadMark::Unreadable => AheadStep::Mark,
    }
}

#[cfg(test)]
mod tests;
