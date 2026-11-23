// SPDX-License-Identifier: AGPL-3.0-only
//! The seconds of the wall clock of a profile: the one place that turns a
//! [`Clock`] into whole seconds since 1970.
//!
//! A clock before 1970 is an error here, never the number 0. What a caller
//! does with that error is its own policy, named at the call site: the rotation
//! schedule and the stamps of `pending_publication` refuse the time, and the
//! display-only time of a notice (`contact_device_notices::notice_seconds`)
//! reads 0.

use std::time::UNIX_EPOCH;

use pigeon_crypto::error::CryptoError;
use pigeon_platform::clock::Clock;

/// The time on `clock` in whole seconds since 1970.
///
/// # Errors
///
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

#[cfg(test)]
mod tests;
