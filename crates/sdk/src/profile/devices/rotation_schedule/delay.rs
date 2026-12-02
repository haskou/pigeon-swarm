// SPDX-License-Identifier: AGPL-3.0-only
//! The delay setting of the mailbox write-key rotation as the SDK hands it out (spec section
//! 4.5.7, decision Q12). The bounds and the one rule that validates them are
//! `pigeon_core::rotation::RotationDelay`; this type wraps it and maps its error.

use pigeon_core::rotation::{
    RotationDelay as CoreRotationDelay, RotationDelayError as CoreRotationDelayError,
};
use thiserror::Error;

/// Why a pair of bounds is not a [`RotationDelay`] (spec section 4.5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RotationDelayError {
    /// The minimum is below 1 h.
    #[error("the minimum delay is below one hour")]
    BelowFloor,
    /// The maximum is above 48 h.
    #[error("the maximum delay is above 48 hours")]
    AboveCeiling,
    /// The maximum is not at least one hour above the minimum: this covers a maximum equal to the
    /// minimum or below it.
    #[error("the maximum delay is not at least one hour above the minimum")]
    SpanTooNarrow,
}

impl RotationDelayError {
    /// The error as this crate holds it.
    const fn from_core(error: CoreRotationDelayError) -> Self {
        match error {
            CoreRotationDelayError::BelowFloor => Self::BelowFloor,
            CoreRotationDelayError::AboveCeiling => Self::AboveCeiling,
            CoreRotationDelayError::SpanTooNarrow => Self::SpanTooNarrow,
        }
    }
}

/// The pair of bounds of the delay before a rotation, in whole seconds: the delay of one mailbox is
/// drawn uniformly from `minimum..=maximum`, so the registrations of one device in several
/// networks are not simultaneous. Every value holds `1 h <= minimum`, `maximum <= 48 h` and
/// `maximum - minimum >= 1 h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RotationDelay(CoreRotationDelay);

impl RotationDelay {
    /// The pair `(minimum_seconds, maximum_seconds)`.
    ///
    /// # Errors
    /// [`RotationDelayError::BelowFloor`] for a minimum below 1 h,
    /// [`RotationDelayError::AboveCeiling`] for a maximum above 48 h,
    /// [`RotationDelayError::SpanTooNarrow`] for a maximum less than one hour above the minimum.
    /// The first of these that applies is returned.
    pub const fn new(
        minimum_seconds: u64,
        maximum_seconds: u64,
    ) -> Result<Self, RotationDelayError> {
        match CoreRotationDelay::new(minimum_seconds, maximum_seconds) {
            Ok(delay) => Ok(Self(delay)),
            Err(error) => Err(RotationDelayError::from_core(error)),
        }
    }

    /// The least delay, in whole seconds.
    #[must_use]
    pub const fn minimum_seconds(&self) -> u64 {
        self.0.minimum_seconds()
    }

    /// The greatest delay, in whole seconds.
    #[must_use]
    pub const fn maximum_seconds(&self) -> u64 {
        self.0.maximum_seconds()
    }

    /// The setting as this crate holds it.
    pub(crate) const fn from_core(delay: CoreRotationDelay) -> Self {
        Self(delay)
    }

    /// The setting as the lower crates hold it.
    pub(crate) const fn to_core(self) -> CoreRotationDelay {
        self.0
    }
}

#[cfg(test)]
mod tests;
