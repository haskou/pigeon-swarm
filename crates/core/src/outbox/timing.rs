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
//! age that cannot be proven; it expires at once. The wait before a copy a node
//! took is sealed again ([`OutboxSettings::is_reseal_due`]) follows the same
//! rule for a sent time in the future: it counts as passed.

use std::time::Duration;

use super::{settings::OutboxSettings, state::Round};
use crate::time::duration_ms;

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
        let milliseconds = duration_ms(unjittered);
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

    /// Whether a copy a node took at `sent_at` (unix seconds) has waited its
    /// `reseal_wait` for an acknowledgement at `now`: the wait is over, or the
    /// copy was taken later than `now` plus the longest delay, a clock that
    /// moved back, whose wait cannot be proven and counts as passed.
    #[must_use]
    pub fn is_reseal_due(&self, sent_at: u64, now: u64) -> bool {
        if sent_at > now.saturating_add(self.max_delay().as_secs()) {
            return true;
        }
        now.saturating_sub(sent_at) >= self.reseal_wait().as_secs()
    }

    /// The time in unix milliseconds at which a copy a node took at `sent_at` (unix seconds) may
    /// be sealed again: the end of its `reseal_wait`, or `now_ms` when
    /// [`OutboxSettings::is_reseal_due`] says the wait is over (it also counts as over for a
    /// sent time beyond the clock). The one place that turns the wait into a time.
    #[must_use]
    pub fn reseal_due_ms(&self, sent_at: u64, now_ms: u64) -> u64 {
        if self.is_reseal_due(sent_at, now_ms / 1000) {
            return now_ms;
        }
        sent_at
            .saturating_mul(1000)
            .saturating_add(duration_ms(self.reseal_wait()))
    }

    /// Whether a copy of `round` that a node took at `sent_at` (unix seconds) may still be sealed
    /// again at `now`: it is in its first round and under the age limit
    /// ([`OutboxSettings::is_expired`]). Only such a copy still needs the history row of its text.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn may_seal_again(&self, round: Round, sent_at: u64, now: u64) -> bool {
        match round {
            Round::First => !self.is_expired(sent_at, now),
            Round::Reseal => false,
        }
    }

    /// Whether a text written at `written_at` (unix seconds) is older at `now` than any of its
    /// copies can wait: the age limit of its first round plus the wait of its re-sealed round.
    /// A written time beyond the clock plus the longest delay counts as past it.
    #[must_use]
    pub fn is_past_lifetime(&self, written_at: u64, now: u64) -> bool {
        if written_at > now.saturating_add(self.max_delay().as_secs()) {
            return true;
        }
        let bound = self
            .max_age()
            .as_secs()
            .saturating_add(self.reseal_wait().as_secs());
        now.saturating_sub(written_at) >= bound
    }
}

#[cfg(test)]
mod tests;
