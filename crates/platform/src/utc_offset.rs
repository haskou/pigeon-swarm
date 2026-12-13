// SPDX-License-Identifier: AGPL-3.0-only
//! The local UTC offset: the [`LocalOffset`] port, its platform adapter
//! [`SystemLocalOffset`] and [`local_utc_offset`], the one function that reads
//! it. A client that shows message times calls this port and never reads the
//! time zone itself, because only this crate has platform `cfg`.
//!
//! The offset is asked for an instant, so a daylight-saving change between two
//! messages shows in the answer. [`UtcOffset`] holds whole seconds and stays
//! within [`MAX_OFFSET_SECONDS`]. When the operating system gives no time zone,
//! or an offset outside that bound, or the instant is out of range, the answer
//! is [`UtcOffset::UTC`]: a time shown in UTC is wrong by a known amount, a
//! refused one is not shown at all.
//!
//! Per target the system zone is read by `jiff` (`TZ`, `/etc/localtime` and the
//! Windows registry; it calls no `localtime_r`, so a multi-threaded process may
//! call it) and, in the browser, by `Date.getTimezoneOffset()`.

use std::time::SystemTime;

mod source;
#[cfg(test)]
mod tests;

/// The widest offset a [`UtcOffset`] holds: 18 hours either side of UTC, more
/// than every zone in use (UTC-12 to UTC+14) and the bound of ISO 8601 offsets
/// in common date libraries.
pub const MAX_OFFSET_SECONDS: i32 = 18 * 60 * 60;

/// A fixed offset from UTC in whole seconds, east positive.
///
/// The value is always within `-MAX_OFFSET_SECONDS..=MAX_OFFSET_SECONDS`;
/// [`UtcOffset::from_seconds`] is the only way to make a non-zero one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct UtcOffset {
    seconds: i32,
}

impl UtcOffset {
    /// No offset: the fallback of [`local_utc_offset`].
    pub const UTC: Self = Self { seconds: 0 };

    /// The offset of `seconds` east of UTC.
    ///
    /// # Errors
    ///
    /// [`UtcOffsetError::OutOfRange`] when `seconds` is beyond
    /// [`MAX_OFFSET_SECONDS`] either way.
    pub const fn from_seconds(seconds: i32) -> Result<Self, UtcOffsetError> {
        if seconds < -MAX_OFFSET_SECONDS || seconds > MAX_OFFSET_SECONDS {
            return Err(UtcOffsetError::OutOfRange { seconds });
        }
        Ok(Self { seconds })
    }

    /// The offset in seconds east of UTC (negative in the Americas).
    #[must_use]
    pub const fn seconds(self) -> i32 {
        self.seconds
    }
}

/// A value that is no valid [`UtcOffset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UtcOffsetError {
    /// The offset is more than [`MAX_OFFSET_SECONDS`] from UTC.
    #[error("UTC offset of {seconds} seconds is beyond 18 hours")]
    OutOfRange {
        /// The refused value, in seconds east of UTC.
        seconds: i32,
    },
}

/// A source of the local UTC offset at an instant.
///
/// Implementations must be cheap, must not block and must not panic. A test
/// supplies a fixed double of its own; the app supplies [`SystemLocalOffset`].
pub trait LocalOffset: Send + Sync {
    /// The offset of the local time zone at `instant`, daylight saving
    /// included.
    fn offset_at(&self, instant: SystemTime) -> UtcOffset;
}

/// The device's local time zone, on every supported target.
///
/// It holds no state and answers through [`local_utc_offset`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemLocalOffset;

impl LocalOffset for SystemLocalOffset {
    fn offset_at(&self, instant: SystemTime) -> UtcOffset {
        local_utc_offset(instant)
    }
}

/// The local UTC offset at `instant`, or [`UtcOffset::UTC`] when the operating
/// system gives none.
#[must_use]
pub fn local_utc_offset(instant: SystemTime) -> UtcOffset {
    #[cfg(not(target_arch = "wasm32"))]
    let reading = source::system_offset_seconds(instant);
    #[cfg(target_arch = "wasm32")]
    let reading = source::browser_date::seconds_east(
        js_sys::Date::new(&source::browser_date::time_value(instant).into()).get_timezone_offset(),
    );
    offset_or_utc(reading)
}

/// The one place that turns a reading into an answer: a missing reading and a
/// reading beyond the bound both fall back to UTC.
fn offset_or_utc(reading: Option<i32>) -> UtcOffset {
    reading
        .and_then(|seconds| UtcOffset::from_seconds(seconds).ok())
        .unwrap_or(UtcOffset::UTC)
}

/// A source that always answers the same offset: the deterministic double of
/// this crate's tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedLocalOffset {
    offset: UtcOffset,
}

#[cfg(test)]
impl FixedLocalOffset {
    /// A source that answers `offset` for every instant.
    #[must_use]
    pub const fn new(offset: UtcOffset) -> Self {
        Self { offset }
    }
}

#[cfg(test)]
impl LocalOffset for FixedLocalOffset {
    fn offset_at(&self, _instant: SystemTime) -> UtcOffset {
        self.offset
    }
}
