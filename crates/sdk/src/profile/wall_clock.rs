// SPDX-License-Identifier: AGPL-3.0-only
//! The seconds and the milliseconds of the wall clock of a profile: the one
//! place that turns a [`Clock`] into whole units since 1970.
//!
//! A clock before 1970 is an error in [`unix_seconds`] and [`unix_millis`],
//! never the number 0. What a caller does with that error is its own policy:
//! the rotation schedule and the stamps of `pending_publication` refuse the
//! time. The times that are only shown or pruned by (the status, queue,
//! custody and notice times) are never a reason to refuse work, so they read 0
//! through [`seconds_or_zero`], the one place that owns that policy for them.
//! The display time of a history message keeps its own millisecond fallback.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_core::error::CoreError;
use pigeon_crypto::error::CryptoError;
use pigeon_platform::clock::Clock;

use super::Profile;

/// The time on `clock` in whole seconds since 1970. Errors:
/// [`CryptoError::ClockBeforeEpoch`] for a clock before 1970: never 0. A clock
/// at exactly 1970 is the time 0, and it is for the caller to say whether that
/// time is usable.
pub(in crate::profile) fn unix_seconds(clock: &dyn Clock) -> Result<u64, CryptoError> {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| CryptoError::ClockBeforeEpoch)
}

/// The time on `clock` in whole seconds since 1970, or 0 for a clock before
/// 1970: for a time that is shown and pruned by, never decided on, so a skewed
/// clock never refuses the work it stamps.
pub(in crate::profile) fn seconds_or_zero(clock: &dyn Clock) -> u64 {
    unix_seconds(clock).unwrap_or(0)
}

/// The time on `clock` in whole milliseconds since 1970, with the rules of
/// [`unix_seconds`]: [`CryptoError::ClockBeforeEpoch`] before 1970, never 0. A
/// clock so far in the future that the count does not fit a `u64` reads as the
/// largest one.
pub(crate) fn unix_millis(clock: &dyn Clock) -> Result<u64, CryptoError> {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .map(duration_ms)
        .map_err(|_| CryptoError::ClockBeforeEpoch)
}

/// `duration` in whole milliseconds, saturating at the largest `u64` for a
/// duration whose count does not fit.
pub(crate) fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl Profile {
    /// The wall clock of this profile in whole seconds, as [`seconds_or_zero`]:
    /// the stamp of a status, queue, custody or notice time.
    pub(in crate::profile) fn stamp_seconds(&self) -> u64 {
        seconds_or_zero(self.wall_clock.as_ref())
    }

    /// The wall clock of this profile in whole milliseconds, as [`unix_millis`], for the
    /// callers that report a clock before 1970 as an error of the core.
    ///
    /// # Errors
    /// [`CoreError`] for a clock before 1970: never the time 0.
    pub(in crate::profile) fn clock_millis(&self) -> Result<u64, CoreError> {
        Ok(unix_millis(self.wall_clock.as_ref())?)
    }
}

#[cfg(test)]
mod tests;
