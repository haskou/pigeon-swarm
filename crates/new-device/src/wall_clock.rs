// SPDX-License-Identifier: AGPL-3.0-only
//! The wall clock as milliseconds since the Unix epoch, the one reading of the
//! time that the linking stamps on a record or a `Put` (ADR 0025 sections 2.6
//! and 2.8.4).
//!
//! The reading comes from the injected [`Clock`] and nothing else: no call
//! reads the system time here, and a time that cannot be expressed is an
//! error, never zero or a default.

use std::time::UNIX_EPOCH;

use pigeon_crypto::clock::Clock;

use crate::error::LinkingError;

/// The clock's time in milliseconds since the Unix epoch.
///
/// # Errors
///
/// [`LinkingError::ClockUnusable`] when the clock reads a time before 1970 or
/// one that does not fit 64 bits of milliseconds.
pub fn now_ms(clock: &dyn Clock) -> Result<u64, LinkingError> {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since_epoch| u64::try_from(since_epoch.as_millis()).ok())
        .ok_or(LinkingError::ClockUnusable)
}

#[cfg(test)]
mod tests;
