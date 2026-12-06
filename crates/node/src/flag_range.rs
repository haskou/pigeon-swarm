// SPDX-License-Identifier: AGPL-3.0-only
//! The one range check of the numeric limit flags of the node: a value is
//! valid when it lies inside the range of its flag, and a refused value names
//! the flag and both ends. Every limit type of the node (`config`, `intro`,
//! `records`) calls it, so no check can drift from another.

use std::{
    num::{NonZeroU32, NonZeroUsize},
    ops::RangeInclusive,
};

/// A value outside the range of its flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OutOfRange {
    /// The flag of the offending value.
    pub(crate) flag: &'static str,
    /// Lowest valid value.
    pub(crate) min: u32,
    /// Highest valid value.
    pub(crate) max: u32,
}

impl OutOfRange {
    const fn of(flag: &'static str, range: &RangeInclusive<u32>) -> Self {
        Self {
            flag,
            min: *range.start(),
            max: *range.end(),
        }
    }
}

/// `value` of `flag`, if it is inside `range`.
///
/// # Errors
/// [`OutOfRange`] naming `flag` and both ends of `range`.
pub(crate) fn in_range(
    flag: &'static str,
    value: u32,
    range: &RangeInclusive<u32>,
) -> Result<u32, OutOfRange> {
    if range.contains(&value) {
        Ok(value)
    } else {
        Err(OutOfRange::of(flag, range))
    }
}

/// Bytes in a MiB, the unit of the budget flags.
pub(crate) const MIB: u64 = 1024 * 1024;

/// `value` MiB as bytes, if it is inside `range`.
///
/// # Errors
/// [`OutOfRange`] naming `flag` and both ends of `range`.
pub(crate) fn mebibytes(
    flag: &'static str,
    value: u32,
    range: &RangeInclusive<u32>,
) -> Result<u64, OutOfRange> {
    Ok(u64::from(in_range(flag, value, range)?) * MIB)
}

/// [`in_range`] as a nonzero count of 32 bits: a zero is refused as out of the
/// range, whatever the range.
///
/// # Errors
/// [`OutOfRange`] for a value outside `range` or zero.
pub(crate) fn nonzero_u32(
    flag: &'static str,
    value: u32,
    range: &RangeInclusive<u32>,
) -> Result<NonZeroU32, OutOfRange> {
    NonZeroU32::new(in_range(flag, value, range)?).ok_or_else(|| OutOfRange::of(flag, range))
}

/// [`in_range`] as a nonzero count of the platform: a zero, or a value that
/// does not fit, is refused as out of the range.
///
/// # Errors
/// [`OutOfRange`] for a value outside `range`, zero, or too large for `usize`.
pub(crate) fn nonzero_usize(
    flag: &'static str,
    value: u32,
    range: &RangeInclusive<u32>,
) -> Result<NonZeroUsize, OutOfRange> {
    usize::try_from(in_range(flag, value, range)?)
        .ok()
        .and_then(NonZeroUsize::new)
        .ok_or_else(|| OutOfRange::of(flag, range))
}

#[cfg(test)]
mod tests;
