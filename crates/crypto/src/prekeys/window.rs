// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a fixed window has passed since a start: the one test of the
//! windows of the prekey rows (spec 3.2.1 rows P1, P4 and P5; ADR 0014
//! sections 2.6.1 and 2.9). The rotation period and the grace of the retired
//! pair use it in milliseconds; `pigeon-core` re-exports it for its windows
//! in Unix seconds (the silent bound, the retired one-time keys). A caller
//! adds its own facts (a stamp not yet set, a clock without a time) first.

/// Whether `now` is at or after `start` plus `window`, all in one unit. A sum
/// that overflows has not been reached, and a `now` before `start` (a clock
/// set back) has not either.
#[must_use]
pub const fn window_has_passed(start: u64, now: u64, window: u64) -> bool {
    match start.checked_add(window) {
        Some(end) => now >= end,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::window_has_passed;

    #[test]
    fn the_window_has_passed_exactly_at_the_start_plus_the_window_and_never_before_the_start() {
        assert!(!window_has_passed(100, 100 + 50 - 1, 50));
        assert!(window_has_passed(100, 100 + 50, 50));
        assert!(window_has_passed(100, 100 + 50 + 1, 50));
        assert!(!window_has_passed(100, 99, 0));
        assert!(window_has_passed(100, 100, 0));
        assert!(!window_has_passed(100, 0, 50));
    }

    #[test]
    fn a_start_whose_end_overflows_never_passes_and_the_last_start_before_overflow_does() {
        assert!(!window_has_passed(u64::MAX - 50 + 1, u64::MAX, 50));
        assert!(window_has_passed(u64::MAX - 50, u64::MAX, 50));
    }
}
