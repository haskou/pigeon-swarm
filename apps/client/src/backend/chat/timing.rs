// SPDX-License-Identifier: AGPL-3.0-only
//! Every duration and size of the chat runtime, in one place, each with a test
//! of the bound the account library sets.
//!
//! The period of the ticks is the library's own `ROTATION_TICK`
//! (`tick::PERIOD`): the client names no number of its own for it.

use std::time::Duration;

/// The longest wait of one read of the inbox. A read returns at once on a
/// notice of a new message while the notify stream of the node is up, so this
/// is the longest a quiet read holds the loop gate and the owner thread of the
/// library, which runs one call at a time. The ticks wait for it. A command of
/// the person does not: it ends the quiet read at once. The next read starts
/// when the window would have ended, so the node does not see the command in
/// the times of the reads. That read waits for no message and no command ends
/// it, so a command waits for the answer of the node there, and at most this
/// long when the node is silent. While commands run with no gap, the inbox is
/// left unread for this long at most, apart from a command that itself takes
/// longer.
pub(super) const RECEIVE_WINDOW: Duration = Duration::from_secs(2);

/// How often one read asks the node again inside its window, only while the
/// notify stream of the node is down (ADR 0036 section 2.4: 1 s for the desktop
/// client). It is at least the floor of the library.
pub(super) const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// The first pause after the node did not answer.
pub(super) const BACKOFF_START: Duration = Duration::from_secs(1);

/// The longest pause after the node did not answer.
pub(super) const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The pause after the queue of the owner thread was full.
pub(super) const BUSY_PAUSE: Duration = Duration::from_millis(200);

/// How often the runtime asks the account library whether the own username is to
/// be renewed. The library decides when it is due.
pub(super) const RENEWAL_CHECK: Duration = Duration::from_hours(24);

/// The longest a contact with something left to send waits for its next try:
/// the longest delay of the outbox of the library (ADR 0021 section 2.6.2).
pub(super) const LONGEST_WAIT: Duration = Duration::from_mins(16);

/// The pause after `pause`: twice as long, at most [`BACKOFF_MAX`].
pub(super) fn next_backoff(pause: Duration) -> Duration {
    pause.saturating_mul(2).min(BACKOFF_MAX)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use pigeon_sdk::handle::MAX_RECEIVE_WAIT;
    use pigeon_sdk::messenger::MIN_RECEIVE_POLL_INTERVAL;

    use super::{
        BACKOFF_MAX, BACKOFF_START, BUSY_PAUSE, FALLBACK_POLL_INTERVAL, RECEIVE_WINDOW,
        next_backoff,
    };

    #[test]
    fn a_read_of_the_inbox_waits_no_longer_than_the_library_allows() {
        assert!(RECEIVE_WINDOW <= MAX_RECEIVE_WAIT);
        assert!(RECEIVE_WINDOW > Duration::ZERO);
    }

    #[test]
    fn the_read_asks_no_more_often_than_the_protocol_floor_and_within_its_window() {
        assert!(FALLBACK_POLL_INTERVAL >= MIN_RECEIVE_POLL_INTERVAL);
        assert!(FALLBACK_POLL_INTERVAL <= RECEIVE_WINDOW);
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
}
