// SPDX-License-Identifier: AGPL-3.0-only
//! Every duration and size of the chat runtime, in one place, each with a test
//! of the bound the account library sets.
//!
//! The period of the ticks is the library's own `ROTATION_TICK`
//! (`tick::PERIOD`): the client names no number of its own for it.

use std::time::Duration;

use pigeon_sdk::port::READ_LIMIT;

/// The longest wait of one read of the inbox. A read returns at once on a
/// notice of a new message while the notify stream of the node is up, so this
/// is the longest a quiet read holds the loop gate and the owner thread of the
/// library, which runs one command at a time and answers a read of the profile
/// beside it. The ticks wait for it. A command of the person does not: it ends
/// the quiet read at once. The next read starts at the end of a window counted
/// from the start of the ended one, so its time never shows the moment of the
/// command. The read that the loop makes then waits for no message and no command
/// ends it, so a command waits there for the answer of the node, this long at
/// most. The read before a resend has no such limit, and a command ends each one.
/// While commands run with no gap, the inbox is left unread for this long at most,
/// or twice as long when such a read was ended in between, apart from a command
/// that itself takes longer.
pub(super) const RECEIVE_WINDOW: Duration = Duration::from_secs(2);

/// How often one read asks the node again inside its window, only while the
/// notify stream of the node is down (ADR 0036 section 2.4: 1 s for the desktop
/// client). It is at least the floor of the library.
pub(super) const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// The longest that a source of the inbox may leave the reads without an answer
/// before the bar shows it as one that failed. It is only for the case that no
/// read ends with an answer or a failure: a failure that the library tells counts
/// at once. Its four times [`READ_LIMIT`] are the read, one of the other source,
/// the confirm of what that one brought, and the read asked for again.
pub(super) const SILENT_AFTER: Duration = READ_LIMIT.saturating_mul(4);

/// The first pause after the node did not answer.
pub(super) const BACKOFF_START: Duration = Duration::from_secs(1);

/// The longest pause after the node did not answer.
pub(super) const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The pause after the queue of the owner thread was full.
pub(in crate::backend) const BUSY_PAUSE: Duration = Duration::from_millis(200);

/// How often the runtime asks the account library whether the own username is to
/// be renewed. The library decides when it is due.
pub(super) const RENEWAL_CHECK: Duration = Duration::from_hours(24);

/// The least time between two questions of the runtime to the own node whether
/// it has the account. Each names the account to the node.
pub(super) const ACCOUNT_ASK_AGAIN: Duration = Duration::from_hours(1);

/// The longest a contact with something left to send waits for its next try:
/// the longest delay of the outbox of the library (ADR 0021 section 2.6.2).
pub(super) const LONGEST_WAIT: Duration = Duration::from_mins(16);

/// The first wait of a contact whose confirm failed. Each try names the account
/// to the nodes of the contact, so the waits grow ([`next_confirm_wait`]).
pub(super) const CONFIRM_WAIT_START: Duration = Duration::from_secs(30);

/// How many times as long as a confirm that failed took all new tries rest.
/// The library runs one command at a time and answers a read of the profile
/// beside it, and silent nodes of a contact can hold a confirm for minutes, with
/// every other command behind it: with this rest the new tries take a fifth of
/// the time at most, and the rest is free for the person.
const CONFIRM_REST: u32 = 4;

/// The rest after a confirm that took `took` and failed: [`CONFIRM_REST`] times
/// as long, at most [`LONGEST_WAIT`].
pub(super) fn rest_after(took: Duration) -> Duration {
    took.saturating_mul(CONFIRM_REST).min(LONGEST_WAIT)
}

/// The wait of a contact after a confirm that failed at the end of the wait
/// `wait`: twice as long, at most [`LONGEST_WAIT`].
pub(super) fn next_confirm_wait(wait: Duration) -> Duration {
    wait.saturating_mul(2).min(LONGEST_WAIT)
}

/// The pause after `pause`: twice as long, at most [`BACKOFF_MAX`].
pub(super) fn next_backoff(pause: Duration) -> Duration {
    pause.saturating_mul(2).min(BACKOFF_MAX)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use pigeon_sdk::handle::MAX_RECEIVE_WAIT;
    use pigeon_sdk::messenger::MIN_RECEIVE_POLL_INTERVAL;
    use pigeon_sdk::port::READ_LIMIT;

    use super::{
        BACKOFF_MAX, BACKOFF_START, BUSY_PAUSE, CONFIRM_WAIT_START, FALLBACK_POLL_INTERVAL,
        LONGEST_WAIT, RECEIVE_WINDOW, SILENT_AFTER, next_backoff, next_confirm_wait, rest_after,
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
    fn a_silence_is_told_after_four_of_the_longest_reads_of_the_library() {
        assert_eq!(SILENT_AFTER, READ_LIMIT * 4);
        assert_eq!(SILENT_AFTER, Duration::from_secs(240));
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
    fn the_rest_after_a_failed_confirm_is_four_times_as_long_up_to_its_cap() {
        let seconds = Duration::from_secs;
        assert_eq!(rest_after(Duration::ZERO), Duration::ZERO);
        assert_eq!(rest_after(seconds(210)), seconds(840));
        assert_eq!(rest_after(seconds(240)), LONGEST_WAIT);
        assert_eq!(rest_after(seconds(241)), LONGEST_WAIT);
        assert_eq!(rest_after(Duration::MAX), LONGEST_WAIT);
    }

    #[test]
    fn the_wait_after_a_failed_confirm_doubles_from_thirty_seconds_to_sixteen_minutes() {
        let mut waits = vec![CONFIRM_WAIT_START];
        for _ in 0..6 {
            waits.push(next_confirm_wait(waits[waits.len() - 1]));
        }
        let seconds: Vec<u64> = waits.iter().map(Duration::as_secs).collect();
        assert_eq!(seconds, [30, 60, 120, 240, 480, 960, 960]);
        assert_eq!(next_confirm_wait(Duration::MAX), LONGEST_WAIT);
    }

    #[test]
    fn the_pause_after_a_full_queue_is_short_and_not_zero() {
        assert!(BUSY_PAUSE > Duration::ZERO);
        assert!(BUSY_PAUSE < BACKOFF_START);
    }
}
