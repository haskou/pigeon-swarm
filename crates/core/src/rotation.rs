// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the rotation schedule that are facts of their inputs: the delay
//! setting of the mailbox write-key rotation and the draw of a deadline (ADR
//! 0021 section 2.6, "When the rotation runs"; spec section 4.5.7, decision
//! Q12), and the silent bound of the static prekey rotation (spec 3.2.1 row
//! P4).
//!
//! The delay is uniform over whole seconds, 1 h to 48 h by default; a user may
//! narrow it, never widen or collapse it ([`RotationDelay::new`]), and no bound
//! is written anywhere else. A failed draw is the error, never a substituted
//! value (see [`DelayDraw`]; ADR 0028 section 2.5.8). The clock, the store and
//! the generator are the caller's. The rounds of the schedule (join, clamp,
//! seal, link, complete) are [`rounds`].

use std::num::NonZeroU64;

use pigeon_crypto::{error::CryptoError, prekeys::RETIRED_STATIC_PREKEY_GRACE};
use thiserror::Error;

use crate::registration::window::window_has_passed;

pub mod rounds;

/// The least the minimum of the delay may be: 1 h, in whole seconds (spec
/// section 4.5.7, Q12).
const FLOOR_SECONDS: u64 = 3_600;
/// The most the maximum of the delay may be: 48 h, in whole seconds (Q12).
const CEILING_SECONDS: u64 = 172_800;
/// The least the maximum must be above the minimum: 1 h (spec section 4.5.7).
const MINIMUM_SPAN_SECONDS: u64 = 3_600;

/// The grace period of a retired static pair in seconds, the unit of the
/// rotation time of its record.
const GRACE_SECONDS: u64 = RETIRED_STATIC_PREKEY_GRACE.as_secs();

/// Why a pair of bounds is not a [`RotationDelay`] (spec section 4.5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RotationDelayError {
    /// The minimum is below 1 h.
    #[error("the minimum delay is below one hour")]
    BelowFloor,
    /// The maximum is above 48 h.
    #[error("the maximum delay is above 48 hours")]
    AboveCeiling,
    /// The maximum is not at least one hour above the minimum: this covers a
    /// maximum equal to the minimum or below it.
    #[error("the maximum delay is not at least one hour above the minimum")]
    SpanTooNarrow,
}

/// Why no deadline came out of a draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DeadlineError {
    /// The draw failed: no value of the range is substituted for it.
    #[error("the draw of the delay failed")]
    Draw(#[from] CryptoError),
    /// The deadline does not fit in whole seconds.
    #[error("the deadline does not fit in whole seconds")]
    Overflow,
}

/// The pair of bounds of the delay before a rotation, in whole seconds
/// (decision Q12, spec section 4.5.7): the delay of one mailbox is drawn
/// uniformly from `minimum..=maximum`, so the registrations of one device in
/// several networks are not simultaneous.
///
/// The bounds are validated when the value is made, so every value holds `1 h
/// <= minimum`, `maximum <= 48 h` and `maximum - minimum >= 1 h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationDelay {
    minimum_seconds: u64,
    maximum_seconds: u64,
}

impl RotationDelay {
    /// The pair `(minimum_seconds, maximum_seconds)`.
    ///
    /// # Errors
    ///
    /// [`RotationDelayError::BelowFloor`] for a minimum below 1 h,
    /// [`RotationDelayError::AboveCeiling`] for a maximum above 48 h,
    /// [`RotationDelayError::SpanTooNarrow`] for a maximum less than one hour
    /// above the minimum (also one equal to it, or below it). The first of
    /// these that applies is returned.
    pub const fn new(
        minimum_seconds: u64,
        maximum_seconds: u64,
    ) -> Result<Self, RotationDelayError> {
        if minimum_seconds < FLOOR_SECONDS {
            return Err(RotationDelayError::BelowFloor);
        }
        if maximum_seconds > CEILING_SECONDS {
            return Err(RotationDelayError::AboveCeiling);
        }
        match maximum_seconds.checked_sub(minimum_seconds) {
            Some(span) if span >= MINIMUM_SPAN_SECONDS => Ok(Self {
                minimum_seconds,
                maximum_seconds,
            }),
            _ => Err(RotationDelayError::SpanTooNarrow),
        }
    }

    /// The least delay, in whole seconds.
    #[must_use]
    pub const fn minimum_seconds(&self) -> u64 {
        self.minimum_seconds
    }

    /// The greatest delay, in whole seconds.
    #[must_use]
    pub const fn maximum_seconds(&self) -> u64 {
        self.maximum_seconds
    }

    /// How many values the delay can take, which is the bound of one draw above
    /// the minimum: `maximum - minimum + 1`, both bounds included.
    fn draw_bound(&self) -> NonZeroU64 {
        NonZeroU64::MIN.saturating_add(self.maximum_seconds.saturating_sub(self.minimum_seconds))
    }

    /// The deadline of a round written at `now`: `now` plus the minimum plus
    /// `offset`, a value below the bound of one draw that `draw` gave.
    ///
    /// # Errors
    ///
    /// [`DeadlineError::Draw`] when the draw fails, [`DeadlineError::Overflow`]
    /// when the sum does not fit in a `u64`.
    pub fn deadline(&self, now: u64, draw: &dyn DelayDraw) -> Result<u64, DeadlineError> {
        let offset = draw.below(self.draw_bound())?;
        self.minimum_seconds
            .checked_add(offset)
            .and_then(|delay| now.checked_add(delay))
            .ok_or(DeadlineError::Overflow)
    }
}

/// The range of the delay of Q12: 1 h to 48 h.
impl Default for RotationDelay {
    fn default() -> Self {
        Self {
            minimum_seconds: FLOOR_SECONDS,
            maximum_seconds: CEILING_SECONDS,
        }
    }
}

/// The draw of a whole number below a bound, which can fail. The product
/// implementation is the hedged generator of the SDK; a test passes its own,
/// scripted.
pub trait DelayDraw {
    /// A whole number in `0..bound`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] or [`CryptoError::Internal`] when the
    /// hedged generator cannot give a value. A caller never replaces a failed
    /// draw with a value of its own: a delay shorter than the setting allows is
    /// not an answer. The error rolls back the transaction of the observation
    /// that writes the schedule. The re-check draw substitutes a value with a
    /// warning instead, because its trait has no error channel and a longer
    /// wait there is safe.
    fn below(&self, bound: NonZeroU64) -> Result<u64, CryptoError>;
}

/// Row P4: whether the second `now` is at or after `rotated_at` plus the grace
/// period of a retired static pair; a sum that overflows has not been reached.
#[must_use]
pub const fn silent_bound_reached(rotated_at: u64, now: u64) -> bool {
    window_has_passed(rotated_at, now, GRACE_SECONDS)
}

#[cfg(test)]
mod tests;
