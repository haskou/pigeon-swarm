// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule of the client retry of a `Register` that got no answer (ADR
//! 0021 section 2.3, "A `Register` that gets no answer"), and [`RetryWait`],
//! the wait of a rotation step on it (ADR 0021 sections 2.3.1 and 2.6.1).
//!
//! A node that drops a `Register` before it answers (its class is full, or the
//! source prefix is over its rate) ends the stream with no answer, and the
//! owner cannot tell that from a lost answer. The owner sends the same signed
//! record again after [`FIRST_RETRY_DELAY`] and doubles the wait for each
//! further try, up to [`MAX_RETRY_DELAY`]. The schedule is pure: it holds no
//! clock, no connection and no record, so a caller with its own limit on the
//! whole wait (the linking reply, `REPLY_DEADLINE`) and a later retry of the
//! rotation share it.

use std::time::{Duration, SystemTime};

/// The wait before the first resend of a `Register`: 60 seconds, the refill
/// time of one commit of `MAILBOX_COMMIT_BURST` (one a minute) and the retry
/// of the rotation (ADR 0021 section 4, "rotation race").
pub(crate) const FIRST_RETRY_DELAY: Duration = Duration::from_secs(60);

/// The longest wait between two sends of a `Register`: 16 minutes, the time
/// the commit bucket of a mailbox needs to refill from empty
/// (`MAILBOX_COMMIT_BURST` = 16 commits, one a minute; ADR 0021 section 2.3). A longer wait would
/// only idle past a full bucket.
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

/// The wait of one step of a rotation that failed and is tried again on
/// [`RetrySchedule::PRODUCTION`], on the wall clock of the device. It never ends
/// by itself, and its holder keeps why the step failed.
pub(crate) struct RetryWait {
    /// The waits still to come.
    schedule: RetrySchedule,
    /// The reading of the device clock at the last failure.
    failed_at: SystemTime,
    /// How long to wait after `failed_at` for the next attempt.
    wait: Duration,
    failed_attempts: u32,
}

impl RetryWait {
    /// The wait after the first failure of a step, at `now`.
    pub(crate) fn after_first_failure(now: SystemTime) -> Self {
        let mut schedule = RetrySchedule::PRODUCTION;
        let wait = schedule.next_delay();
        Self {
            schedule,
            failed_at: now,
            wait,
            failed_attempts: 1,
        }
    }

    /// The wait after a failure at `now`: the next one after `earlier`, or the first of the
    /// schedule when no failure came before it.
    pub(crate) fn after_failure(earlier: Option<Self>, now: SystemTime) -> Self {
        let Some(mut wait) = earlier else {
            return Self::after_first_failure(now);
        };
        wait.failed_again(now);
        wait
    }

    /// The step failed once more, at `now`: the next wait of the schedule.
    pub(crate) fn failed_again(&mut self, now: SystemTime) {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        self.failed_at = now;
        self.wait = self.schedule.next_delay();
    }

    /// Whether the next attempt may start at `now`. A reading before the last
    /// failure is a clock set back: the wait restarts from that reading.
    pub(crate) fn is_over(&mut self, now: SystemTime) -> bool {
        self.failed_at = self.failed_at.min(now);
        now.duration_since(self.failed_at).unwrap_or(Duration::ZERO) >= self.wait
    }

    /// How many attempts failed in a row.
    pub(crate) const fn failed_attempts(&self) -> u32 {
        self.failed_attempts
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

    const START: SystemTime = SystemTime::UNIX_EPOCH;

    const fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    #[test]
    fn a_wait_is_over_at_60_seconds_and_doubles_with_every_failure_up_to_16_minutes() {
        let mut wait = RetryWait::after_first_failure(START);
        let mut failed_at = START;
        for (attempt, length) in (1..).zip([60, 120, 240, 480, 960, 960]) {
            assert_eq!(wait.failed_attempts(), attempt);
            assert!(!wait.is_over(failed_at + seconds(length - 1)), "{length}");
            assert!(wait.is_over(failed_at + seconds(length)), "{length}");
            failed_at += seconds(length);
            wait.failed_again(failed_at);
        }
    }

    #[test]
    fn the_wait_after_a_failure_is_the_first_one_or_the_next_after_an_earlier_one() {
        let mut earlier = None;
        let mut failed_at = START;
        for (attempts, length) in [(1, 60), (2, 120), (3, 240)] {
            let mut wait = RetryWait::after_failure(earlier, failed_at);
            assert_eq!(wait.failed_attempts(), attempts);
            assert!(!wait.is_over(failed_at + seconds(length - 1)), "{length}");
            assert!(wait.is_over(failed_at + seconds(length)), "{length}");
            failed_at += seconds(length);
            earlier = Some(wait);
        }
    }

    #[test]
    fn a_clock_set_back_restarts_the_wait_from_its_reading_each_time() {
        let now = START + seconds(10_000);
        let mut wait = RetryWait::after_first_failure(now);

        assert!(!wait.is_over(now - seconds(3_600)));
        assert!(!wait.is_over(now - seconds(3_541)));
        assert!(!wait.is_over(now - seconds(7_200)));
        assert!(!wait.is_over(now - seconds(7_141)));
        assert!(wait.is_over(now - seconds(7_140)));
    }
}
