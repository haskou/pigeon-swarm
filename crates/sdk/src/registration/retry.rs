// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule of the client retry of a `Register` that got no answer (ADR
//! 0021 section 2.3, "A `Register` that gets no answer"; spec section 4.5.3).
//!
//! A node that drops a `Register` before it answers (its class is full, or the
//! source prefix is over its rate) ends the stream with no answer, and the
//! owner cannot tell that from a lost answer. The owner sends the same signed
//! record again after [`FIRST_RETRY_DELAY`] and doubles the wait for each
//! further try, up to [`MAX_RETRY_DELAY`]. The schedule is pure: it holds no
//! clock, no connection and no record, so a caller with its own limit on the
//! whole wait (the linking reply, `REPLY_DEADLINE`) and a later retry of the
//! rotation (PS-1263, PS-504) share it.

use std::time::Duration;

/// The wait before the first resend of a `Register`: 60 seconds, the refill
/// time of one commit of `MAILBOX_COMMIT_BURST` (one a minute) and the retry
/// of PS-808 (ADR 0021 section 4, "rotation race"; SL-DEC-PS597-r2).
pub(crate) const FIRST_RETRY_DELAY: Duration = Duration::from_secs(60);

/// The longest wait between two sends of a `Register`: 16 minutes, the time
/// the commit bucket of a mailbox needs to refill from empty
/// (`MAILBOX_COMMIT_BURST` = 16 commits, one a minute; ADR 0021 section 2.3,
/// SL-DEC-PS597-r2). A longer wait would only idle past a full bucket.
pub(crate) const MAX_RETRY_DELAY: Duration = Duration::from_mins(16);

/// The waits between the sends of one `Register`: the first one, then double
/// each time, never above the cap. It never ends: the caller decides when to
/// stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetrySchedule {
    next: Duration,
    cap: Duration,
}

impl RetrySchedule {
    /// The schedule of the product: [`FIRST_RETRY_DELAY`], doubling up to
    /// [`MAX_RETRY_DELAY`].
    pub(crate) const PRODUCTION: Self = Self::new(FIRST_RETRY_DELAY, MAX_RETRY_DELAY);

    /// A schedule that starts at `first` and doubles up to `cap`. Crate-private
    /// so that a unit test can run the retry in milliseconds; no setter or
    /// switch reaches it from outside the crate.
    pub(crate) const fn new(first: Duration, cap: Duration) -> Self {
        Self { next: first, cap }
    }

    /// The wait before the next send; the one after it is twice as long,
    /// saturating at the cap.
    pub(crate) fn next_delay(&mut self) -> Duration {
        let delay = self.next.min(self.cap);
        self.next = delay.saturating_mul(2).min(self.cap);
        delay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_schedule_starts_at_60_seconds_doubles_and_stops_at_16_minutes() {
        let mut schedule = RetrySchedule::PRODUCTION;
        let waits: Vec<u64> = (0..7).map(|_| schedule.next_delay().as_secs()).collect();
        assert_eq!(waits, [60, 120, 240, 480, 960, 960, 960]);
    }

    #[test]
    fn the_cap_is_the_refill_time_of_sixteen_commits_a_minute_apart() {
        assert_eq!(MAX_RETRY_DELAY, FIRST_RETRY_DELAY * 16);
    }

    #[test]
    fn a_first_wait_above_the_cap_is_cut_to_the_cap() {
        let mut schedule = RetrySchedule::new(Duration::from_secs(90), Duration::from_secs(60));
        assert_eq!(schedule.next_delay(), Duration::from_secs(60));
        assert_eq!(schedule.next_delay(), Duration::from_secs(60));
    }

    #[test]
    fn doubling_saturates_instead_of_overflowing() {
        let mut schedule = RetrySchedule::new(Duration::MAX, Duration::MAX);
        assert_eq!(schedule.next_delay(), Duration::MAX);
        assert_eq!(schedule.next_delay(), Duration::MAX);
    }
}
