// SPDX-License-Identifier: AGPL-3.0-only
//! What a device does about a time of its own prekeys that is later than its clock (ADR 0014
//! section 2.6.1). Either that time was written under a clock that was ahead, or the clock is
//! behind now, and the device cannot tell which. So it notes when it first saw it and acts only
//! after [`LASTING`].
//!
//! - **The mark** `prekeys.clock-ahead.v1`: the [`NotedTime`] at which a look first found such a
//!   time.
//! - **The steps** are the rows A0 to A4 of [`ahead_step`]. What acting means is the caller's: it
//!   sets such stamps to now, rotates a pair with such a creation time, and takes such a rotation
//!   time as past the silent bound.

use std::time::Duration;

use pigeon_crypto::prekeys::RETIRED_STATIC_PREKEY_GRACE;

use super::{noted_time::NotedTime, window::window_has_passed};
use crate::time::duration_ms;

/// How long a time must have been later than the clock before the device acts on it: as long as a
/// retired key is kept, so a clock that is behind for less than that changes no stamp.
pub const LASTING: Duration = RETIRED_STATIC_PREKEY_GRACE;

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
///
/// A mark that is later than `now` or that does not read counts as new, never as old: it can only
/// make the device wait longer. The late rule ([`late_step`](super::late_wipe::late_step)) reads
/// its note the other way round.
#[must_use]
#[deny(clippy::wildcard_enum_match_arm)]
pub fn ahead_step(is_ahead: bool, mark: NotedTime, now: Option<u64>) -> AheadStep {
    let Some(now) = now else {
        return AheadStep::Leave;
    };
    if !is_ahead {
        return match mark {
            NotedTime::Absent => AheadStep::Leave,
            NotedTime::At(_) | NotedTime::Unreadable => AheadStep::Forget,
        };
    }
    match mark {
        NotedTime::At(marked) if window_has_passed(marked, now, duration_ms(LASTING)) => {
            AheadStep::Act
        }
        NotedTime::At(marked) if marked <= now => AheadStep::Leave,
        NotedTime::Absent | NotedTime::At(_) | NotedTime::Unreadable => AheadStep::Mark,
    }
}

#[cfg(test)]
mod tests;
