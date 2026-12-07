// SPDX-License-Identifier: AGPL-3.0-only
//! Every duration and size of the chat runtime, in one place, each with a test
//! of the bound the account library sets.
//!
//! The tick of the rotations and of the retries is the library's own
//! `ROTATION_TICK`: the client names no number of its own for it.

use std::time::Duration;

/// How long one read of the inbox waits for a message. The owner thread of
/// the library runs one command at a time, so a command of the UI waits at
/// most this long behind a read.
// TODO(PS-1817): the values the security lead pins for the receive window.
pub(super) const RECEIVE_WINDOW: Duration = Duration::from_secs(2);

/// How often one read asks the node again inside its window.
pub(super) const RECEIVE_INTERVAL: Duration = Duration::from_secs(1);

/// The first pause after the node did not answer.
pub(super) const BACKOFF_START: Duration = Duration::from_secs(1);

/// The longest pause after the node did not answer.
pub(super) const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The pause after the queue of the owner thread was full.
pub(super) const BUSY_PAUSE: Duration = Duration::from_millis(200);

/// The pause after `pause`: twice as long, at most [`BACKOFF_MAX`].
pub(super) fn next_backoff(pause: Duration) -> Duration {
    pause.saturating_mul(2).min(BACKOFF_MAX)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use pigeon_sdk::handle::MAX_RECEIVE_WAIT;
    use pigeon_sdk::messenger::{MIN_RECEIVE_POLL_INTERVAL, ROTATION_TICK};

    use super::{
        BACKOFF_MAX, BACKOFF_START, BUSY_PAUSE, RECEIVE_INTERVAL, RECEIVE_WINDOW, next_backoff,
    };

    #[test]
    fn a_read_of_the_inbox_waits_no_longer_than_the_library_allows() {
        assert!(RECEIVE_WINDOW <= MAX_RECEIVE_WAIT);
        assert!(RECEIVE_WINDOW > Duration::ZERO);
    }

    #[test]
    fn the_read_asks_no_more_often_than_the_protocol_floor_and_within_its_window() {
        assert!(RECEIVE_INTERVAL >= MIN_RECEIVE_POLL_INTERVAL);
        assert!(RECEIVE_INTERVAL <= RECEIVE_WINDOW);
    }

    #[test]
    fn the_pause_after_a_silent_node_grows_to_its_cap_and_stays_there() {
        assert!(BACKOFF_START <= BACKOFF_MAX);
        assert_eq!(next_backoff(BACKOFF_START), BACKOFF_START * 2);
        let mut pause = BACKOFF_START;
        for _ in 0..20 {
            pause = next_backoff(pause);
            assert!(pause <= BACKOFF_MAX);
        }
        assert_eq!(pause, BACKOFF_MAX);
        assert_eq!(next_backoff(Duration::MAX), BACKOFF_MAX);
    }

    #[test]
    fn the_pause_after_a_full_queue_is_short_and_not_zero() {
        assert!(BUSY_PAUSE > Duration::ZERO);
        assert!(BUSY_PAUSE < BACKOFF_START);
    }

    #[test]
    fn the_tick_is_the_constant_of_the_library() {
        // The tick task waits `ROTATION_TICK`; this pins the path the client names.
        assert!(ROTATION_TICK > RECEIVE_WINDOW);
    }
}
