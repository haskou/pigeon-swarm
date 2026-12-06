// SPDX-License-Identifier: AGPL-3.0-only
//! The delay setting of Q12 (spec section 4.5.7), the arithmetic of one
//! deadline and the silent bound of row P4, on values: which pairs are refused
//! and with which error, that the draw is inclusive of both bounds, and which
//! window the silent bound is.

use std::num::NonZeroU64;

use pigeon_crypto::error::CryptoError;

use super::{
    DeadlineError, DelayDraw, GRACE_SECONDS, RotationDelay, RotationDelayError,
    silent_bound_reached,
};

const HOUR: u64 = 3_600;
const TWO_DAYS: u64 = 48 * HOUR;

/// A draw that answers one value, or fails.
struct Answer(Result<u64, CryptoError>);

impl DelayDraw for Answer {
    fn below(&self, _bound: NonZeroU64) -> Result<u64, CryptoError> {
        self.0
    }
}

/// A draw that answers its own bound minus one: the last value it may give.
struct Last;

impl DelayDraw for Last {
    fn below(&self, bound: NonZeroU64) -> Result<u64, CryptoError> {
        Ok(bound.get() - 1)
    }
}

#[test]
fn the_default_is_one_hour_to_forty_eight_hours() {
    let delay = RotationDelay::default();
    assert_eq!(
        (delay.minimum_seconds(), delay.maximum_seconds()),
        (HOUR, TWO_DAYS)
    );
    assert_eq!(RotationDelay::new(HOUR, TWO_DAYS), Ok(delay));
}

#[test]
fn a_minimum_below_one_hour_is_refused() {
    for minimum in [0, 1, HOUR - 1] {
        assert_eq!(
            RotationDelay::new(minimum, TWO_DAYS),
            Err(RotationDelayError::BelowFloor),
            "minimum {minimum}"
        );
    }
}

#[test]
fn a_maximum_above_forty_eight_hours_is_refused() {
    for maximum in [TWO_DAYS + 1, u64::MAX] {
        assert_eq!(
            RotationDelay::new(HOUR, maximum),
            Err(RotationDelayError::AboveCeiling),
            "maximum {maximum}"
        );
    }
}

#[test]
fn a_gap_below_one_hour_is_refused() {
    for gap in [1, HOUR - 1] {
        assert_eq!(
            RotationDelay::new(2 * HOUR, 2 * HOUR + gap),
            Err(RotationDelayError::SpanTooNarrow),
            "gap {gap}"
        );
    }
}

#[test]
fn a_minimum_equal_to_the_maximum_or_above_it_is_refused() {
    assert_eq!(
        RotationDelay::new(2 * HOUR, 2 * HOUR),
        Err(RotationDelayError::SpanTooNarrow)
    );
    assert_eq!(
        RotationDelay::new(3 * HOUR, 2 * HOUR),
        Err(RotationDelayError::SpanTooNarrow)
    );
}

#[test]
fn the_first_error_that_applies_is_the_one_returned() {
    assert_eq!(
        RotationDelay::new(0, u64::MAX),
        Err(RotationDelayError::BelowFloor)
    );
    assert_eq!(
        RotationDelay::new(TWO_DAYS + 1, TWO_DAYS + 2),
        Err(RotationDelayError::AboveCeiling)
    );
}

#[test]
fn a_user_may_narrow_the_range_to_its_least_span_and_no_further() {
    let narrowest = RotationDelay::new(HOUR, 2 * HOUR).unwrap();
    assert_eq!(
        (narrowest.minimum_seconds(), narrowest.maximum_seconds()),
        (HOUR, 2 * HOUR)
    );
    let top = RotationDelay::new(TWO_DAYS - HOUR, TWO_DAYS).unwrap();
    assert_eq!(top.maximum_seconds(), TWO_DAYS);
    assert!(RotationDelay::new(HOUR, 2 * HOUR - 1).is_err());
}

#[test]
fn the_draw_is_inclusive_of_both_bounds() {
    let delay = RotationDelay::new(2 * HOUR, 5 * HOUR).unwrap();
    let now = 1_000_000;
    assert_eq!(delay.deadline(now, &Answer(Ok(0))), Ok(now + 2 * HOUR));
    assert_eq!(delay.deadline(now, &Last), Ok(now + 5 * HOUR));
    // The bound the draw is asked for holds every value of the range.
    assert_eq!(delay.draw_bound().get(), 3 * HOUR + 1);
}

#[test]
fn a_draw_that_fails_gives_no_deadline_and_no_value_of_the_range() {
    let delay = RotationDelay::default();
    assert_eq!(
        delay.deadline(1_000, &Answer(Err(CryptoError::Internal))),
        Err(DeadlineError::Draw(CryptoError::Internal))
    );
}

#[test]
fn a_deadline_that_does_not_fit_in_whole_seconds_is_refused() {
    let delay = RotationDelay::default();
    assert_eq!(
        delay.deadline(u64::MAX - 1, &Answer(Ok(0))),
        Err(DeadlineError::Overflow)
    );
    assert_eq!(
        delay.deadline(u64::MAX - HOUR, &Answer(Ok(0))),
        Ok(u64::MAX),
        "the last second that fits"
    );
}

#[test]
fn a_draw_that_pushes_the_minimum_over_the_largest_second_is_refused() {
    let delay = RotationDelay::default();
    assert_eq!(
        delay.deadline(0, &Answer(Ok(u64::MAX))),
        Err(DeadlineError::Overflow)
    );
}

#[test]
fn the_silent_bound_is_the_rotation_plus_the_thirty_days_of_the_grace() {
    let rotated_at = 1_790_000_000;
    assert_eq!(GRACE_SECONDS, 2_592_000);
    assert!(!silent_bound_reached(
        rotated_at,
        rotated_at + 2_592_000 - 1
    ));
    assert!(silent_bound_reached(rotated_at, rotated_at + 2_592_000));
}
