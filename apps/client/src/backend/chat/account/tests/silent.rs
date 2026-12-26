// SPDX-License-Identifier: AGPL-3.0-only
//! What the loop says of a node that leaves the reads without an answer, while
//! the library tells no failure.

use super::own_node::{another, rig_on_stored};
use super::person::reading_since;
use super::*;
use crate::backend::chat::timing::SILENT_AFTER;
use crate::port::chat::NodeAnswer;

/// A moment, so that what a window came to at its end was told.
pub(super) const MOMENT: Duration = Duration::from_millis(1);

/// A little into the first window, where the silence of these tests begins.
pub(super) const INTO: Duration = Duration::from_millis(100);

/// What makes a part of the inbox silent, and the state that it leads to.
type Silence = (fn(&Recording), LinkState);

/// Each way for the inbox to be silent.
fn silences() -> [Silence; 3] {
    [
        (Recording::silence_the_mailbox, LinkState::Unreachable),
        (Recording::silence_the_first_messages, LinkState::Partly),
        (
            |double| {
                double.silence_the_mailbox();
                double.silence_the_first_messages();
            },
            LinkState::Unreachable,
        ),
    ]
}

/// The node answers every read again.
fn answer(double: &Recording) {
    double.fail_the_mailbox(false);
    double.fail_the_first_messages(false);
}

/// The times, since the first read, of every read that `rig` made, also of those
/// that waited for no message.
pub(super) fn times_of_reads(rig: &Rig) -> Vec<Duration> {
    let mut times = rig.double.times_of(&read());
    times.extend(rig.double.times_of(&Call::Poll));
    times.sort();
    times.iter().map(|time| *time - times[0]).collect()
}

/// The time between each two reads that follow each other, of the same reads.
pub(super) fn gaps_of_reads(rig: &Rig) -> Vec<Duration> {
    times_of_reads(rig)
        .windows(2)
        .map(|pair| pair[1].saturating_sub(pair[0]))
        .collect()
}

#[test]
fn a_silence_longer_than_the_limit_is_told_once_and_the_first_answer_takes_it_back() {
    run(async {
        for (silence, state) in silences() {
            let mut rig = reading_since(INTO).await;
            silence(&rig.double);
            tokio::time::sleep(SILENT_AFTER).await;
            assert_eq!(rig.link_told(), None, "{state:?}");
            tokio::time::sleep(RECEIVE_WINDOW).await;
            assert_eq!(rig.link_told(), Some(state));
            tokio::time::sleep(SILENT_AFTER * 3).await;
            assert!(rig.events.try_recv().is_err(), "{state:?}");
            answer(&rig.double);
            tokio::time::sleep(RECEIVE_WINDOW).await;
            assert_eq!(rig.link_told(), Some(LinkState::Connected));
            assert!(rig.events.try_recv().is_err(), "{state:?}");
        }
    });
}

#[test]
fn silences_of_239_seconds_that_an_answer_ends_are_never_told() {
    run(async {
        for (silence, state) in silences() {
            let mut rig = reading_since(INTO).await;
            // Longer than the limit together, and none of them alone.
            for _ in 0..4 {
                silence(&rig.double);
                tokio::time::sleep(Duration::from_secs(239)).await;
                answer(&rig.double);
                tokio::time::sleep(RECEIVE_WINDOW).await;
            }
            assert!(rig.events.try_recv().is_err(), "{state:?}");
        }
    });
}

#[test]
fn a_read_that_fails_after_a_short_silence_is_told_at_the_end_of_that_window() {
    run(async {
        let mut rig = reading_since(INTO).await;
        rig.double.silence_the_mailbox();
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(rig.events.try_recv().is_err());
        rig.double.fail_the_mailbox(true);
        tokio::time::sleep(RECEIVE_WINDOW).await;
        assert_eq!(rig.link_told(), Some(LinkState::Unreachable));
        assert!(rig.events.try_recv().is_err());
    });
}

#[test]
fn a_silence_moves_no_read_and_adds_none() {
    run(async {
        let watched = SILENT_AFTER * 4;
        let answered = reading_since(INTO).await;
        tokio::time::sleep(watched).await;
        let wanted = times_of_reads(&answered);
        assert!(wanted.len() > 50, "{wanted:?}");
        for (silence, state) in silences() {
            let mut rig = reading_since(INTO).await;
            silence(&rig.double);
            tokio::time::sleep(watched).await;
            assert_eq!(rig.link_told(), Some(state));
            assert_eq!(times_of_reads(&rig), wanted, "{state:?}");
            // Only a node that cannot be reached is asked without a wait.
            let asked = rig.count(&Call::Poll) > 0;
            assert_eq!(asked, state == LinkState::Unreachable);
        }
    });
}

#[test]
fn a_silent_mailbox_beside_a_queue_that_failed_moves_no_read_either() {
    run(async {
        let watched = SILENT_AFTER * 4;
        let answered = reading_since(INTO).await;
        tokio::time::sleep(watched).await;
        let wanted = times_of_reads(&answered);
        let mut rig = reading_since(INTO).await;
        // The queue failed first. While the mailbox is silent nothing reads it
        // again, so each window still ends with that old error.
        rig.double.fail_the_first_messages(true);
        rig.double.silence_the_mailbox();
        tokio::time::sleep(watched).await;
        assert_eq!(rig.link_told(), Some(LinkState::Partly));
        assert_eq!(rig.link_told(), Some(LinkState::Unreachable));
        assert!(rig.events.try_recv().is_err());
        assert_eq!(times_of_reads(&rig), wanted);
    });
}

#[test]
fn a_read_that_was_cut_and_one_that_ran_out_of_time_tell_nothing() {
    run(async {
        let began = Instant::now();
        let mut rig = reading_since(INTO).await;
        rig.double.silence_the_mailbox();
        // The last window that ended came before the limit, and the limit is over
        // when the command cuts the next one.
        tokio::time::sleep_until(began + SILENT_AFTER + RECEIVE_WINDOW / 2).await;
        assert!(rig.events.try_recv().is_err());
        // The read after the command gives nothing for a whole window.
        rig.double.flood(Duration::from_secs(3600));
        rig.command().await;
        let quiet = rig.count(&read());
        until("the next quiet read", || rig.count(&read()) == quiet + 1).await;
        assert_eq!(rig.count(&Call::Poll), 1);
        assert!(rig.events.try_recv().is_err());
        // The first window that ends says it.
        tokio::time::sleep(RECEIVE_WINDOW + MOMENT).await;
        assert_eq!(rig.link_told(), Some(LinkState::Unreachable));
    });
}

#[test]
fn a_silent_own_node_does_not_take_back_that_another_node_answered() {
    run(async {
        let double = Recording::answering(vec![Err(another())]);
        double.stay_quiet();
        let mut rig = rig_on_stored(double);
        rig.double.silence_the_mailbox();
        assert!(rig.spawn(NO_TICK));
        until("the second read", || rig.reads() == 2).await;
        assert_eq!(rig.answers(), [NodeAnswer::Another]);
        // Before the limit, and long after it.
        for silent in [RECEIVE_WINDOW * 2, SILENT_AFTER * 2] {
            tokio::time::sleep(silent).await;
            assert_eq!(rig.answers(), [], "{silent:?}");
        }
        rig.double.fail_the_mailbox(false);
        tokio::time::sleep(RECEIVE_WINDOW).await;
        assert_eq!(rig.answers(), [NodeAnswer::Itself]);
    });
}

#[test]
fn a_message_while_the_mailbox_is_silent_is_no_answer_of_the_own_node() {
    run(async {
        // It can come from the queue for first messages, or have waited here.
        let double = Recording::answering(vec![Err(another()), Ok(InboxOutcome::Control)]);
        double.stay_quiet();
        let mut rig = rig_on_stored(double);
        rig.double.silence_the_mailbox();
        assert!(rig.spawn(NO_TICK));
        until("the third read", || rig.reads() == 3).await;
        assert_eq!(rig.answers(), [NodeAnswer::Another]);
    });
}

#[test]
fn after_a_sleep_of_the_computer_a_node_that_works_shows_as_away_until_it_answers() {
    run(async {
        let mut rig = reading_since(INTO).await;
        // The sleep cut a read, and the time of it counts as silence.
        rig.double.silence_the_mailbox();
        tokio::time::advance(Duration::from_hours(8)).await;
        tokio::time::sleep(MOMENT).await;
        assert_eq!(rig.link_told(), Some(LinkState::Unreachable));
        answer(&rig.double);
        tokio::time::sleep(RECEIVE_WINDOW).await;
        assert_eq!(rig.link_told(), Some(LinkState::Connected));
    });
}
