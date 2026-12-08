// SPDX-License-Identifier: AGPL-3.0-only
//! The conversions between the unix seconds and the unix milliseconds that the stored times are
//! kept in: whole seconds round down, milliseconds saturate at the largest `u64`, so a time far
//! beyond the clock never wraps into the past. The due rules of the schedules are in
//! [`crate::schedule`].

/// The whole seconds of the time `milliseconds`: the second the time falls in.
#[must_use]
pub const fn seconds_of(milliseconds: u64) -> u64 {
    milliseconds / 1_000
}

/// The first millisecond of the second `seconds`, saturating at the largest `u64`.
#[must_use]
pub const fn ms_of(seconds: u64) -> u64 {
    seconds.saturating_mul(1_000)
}

/// The last millisecond of the second `seconds`, saturating at the largest `u64`: the latest
/// time the clock that read `seconds` can have stood at.
#[must_use]
pub const fn end_of_second_ms(seconds: u64) -> u64 {
    ms_of(seconds).saturating_add(999)
}

#[cfg(test)]
mod tests;
