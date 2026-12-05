// SPDX-License-Identifier: AGPL-3.0-only
//! The two time rules of a queued copy, as pure functions of the settings and
//! of values the caller injects: the wait before the next attempt on an
//! address ([`OutboxSettings::next_attempt`]) and the age limit
//! ([`OutboxSettings::is_expired`]).
//!
//! A wait starts at the first delay, grows by the integer factor each time up
//! to the longest delay, and is then drawn uniformly in `[d x (1 - j), d]`
//! with `j` the jitter share, so many clients that lost a node do not return
//! together. The draw is the caller's (`pigeon-crypto` only); a wait below
//! [`MIN_ATTEMPT_DELAY`] is raised to it, so no setting hammers a node. A copy
//! whose enqueue time is later than the clock plus the longest delay has an
//! age that cannot be proven; it expires at once.

use std::time::Duration;

use super::settings::OutboxSettings;

/// The shortest wait between two attempts on one address, and the lowest first
/// delay a setting may have: nodes rate-limit per source prefix.
pub const MIN_ATTEMPT_DELAY: Duration = Duration::from_secs(5);

impl OutboxSettings {
    /// The wait before attempt `attempt + 1` on an address that failed
    /// `attempt + 1` times; `attempt` 0 is the wait after the first failure.
    ///
    /// `draw_below(bound)` returns a uniform whole number in `0..bound` with
    /// `bound` at least 1; a larger answer is cut to the top of the range. The
    /// result is in `[d x (1 - j), d]` and never under [`MIN_ATTEMPT_DELAY`].
    #[must_use]
    pub fn next_attempt(&self, attempt: u32, draw_below: impl FnOnce(u64) -> u64) -> Duration {
        let unjittered = self.unjittered_delay(attempt);
        // The delay is at most one hour (validated), so no product overflows.
        let milliseconds = u64::try_from(unjittered.as_millis()).unwrap_or(u64::MAX);
        let kept = milliseconds.saturating_mul(100 - u64::from(self.jitter_percent())) / 100;
        let width = milliseconds - kept;
        let drawn = draw_below(width + 1).min(width);
        Duration::from_millis(kept + drawn).max(MIN_ATTEMPT_DELAY)
    }

    /// `first_delay x factor^attempt`, cut to the longest delay.
    fn unjittered_delay(&self, attempt: u32) -> Duration {
        let mut delay = self.first_delay();
        for _ in 0..attempt {
            if delay >= self.max_delay() {
                break;
            }
            delay = delay.saturating_mul(self.factor());
        }
        delay.min(self.max_delay())
    }

    /// Whether a copy queued at `enqueued_at` (unix seconds) is over its age
    /// limit at `now` (unix seconds): its age reached the maximum, or it was
    /// queued later than `now` plus the longest delay, a clock that moved back.
    #[must_use]
    pub fn is_expired(&self, enqueued_at: u64, now: u64) -> bool {
        if enqueued_at > now.saturating_add(self.max_delay().as_secs()) {
            return true;
        }
        now.saturating_sub(enqueued_at) >= self.max_age().as_secs()
    }
}

#[cfg(test)]
mod tests;
