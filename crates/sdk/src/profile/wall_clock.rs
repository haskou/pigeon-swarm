// SPDX-License-Identifier: AGPL-3.0-only
//! The seconds and the milliseconds of the wall clock of a profile: the one
//! place that turns a [`Clock`] into whole units since 1970.
//!
//! A clock before 1970 is an error here, never the number 0. What a caller
//! does with that error is its own policy, named at the call site: the rotation
//! schedule and the stamps of `pending_publication` refuse the time, and the
//! display-only time of a notice (`contact_device_notices::notice_seconds`) and
//! of a history message (`history::history_time_ms`) read 0.

use std::time::UNIX_EPOCH;

use pigeon_crypto::error::CryptoError;
use pigeon_platform::clock::Clock;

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

/// The time on `clock` in whole milliseconds since 1970, with the rules of
/// [`unix_seconds`]: [`CryptoError::ClockBeforeEpoch`] before 1970, never 0. A
/// clock so far in the future that the count does not fit a `u64` reads as the
/// largest one.
pub(in crate::profile) fn unix_millis(clock: &dyn Clock) -> Result<u64, CryptoError> {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .map_err(|_| CryptoError::ClockBeforeEpoch)
}

#[cfg(test)]
mod tests;
