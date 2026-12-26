// SPDX-License-Identifier: AGPL-3.0-only
//! What a command of the person does to the read of the inbox that runs, and
//! what no command does.

use std::rc::Rc;

use tokio::sync::oneshot;

use super::partly::timed_out;
use super::silent::{INTO, MOMENT, gaps_of_reads};
use super::*;
use crate::backend::chat::account::recording::account;
use crate::backend::chat::open::spawn_renewals;
use crate::backend::chat::retry::resend_waiting;
use crate::backend::chat::session::key_of;
use crate::backend::chat::thread::spawn;
use crate::backend::chat::timing::SILENT_AFTER;

/// A little less than the window of one read.
const NEARLY_A_WINDOW: Duration = Duration::from_millis(1999);

impl Rig {
    /// The person gives a command that calls the library once: the time from
    /// now until its answer.
    pub(super) async fn command(&self) -> Duration {
        let (reply, answer) = oneshot::channel();
        let double = self.double.clone();
        let given = Instant::now();
        spawn(&self.shared, reply, |_| async move { double.ask().await });
        assert!(answer.await.is_ok(), "the command gave no answer");
        given.elapsed()
    }
}

/// A rig whose inbox stays quiet, `into` its first read.
pub(super) async fn reading_since(into: Duration) -> Rig {
    let double = Recording::default();
    double.stay_quiet();
    let rig = Rig::new(double);
    assert!(rig.spawn(NO_TICK));
    tokio::time::sleep(into).await;
    assert_eq!(rig.double.calls(), [read()]);
    rig
}

#[test]
fn a_command_is_answered_before_the_quiet_read_it_came_into_would_end() {
    run(async {
        let rig = reading_since(Duration::from_millis(100)).await;
        assert_eq!(rig.command().await, Duration::ZERO);
    });
}

/// The times, since its first read, at which a loop asks the node in its first
/// [`WINDOWS`] windows, when the person gives a command at each of `steps`,
/// counted in milliseconds from that read. With `waiting`, a contact has
/// something to send and the retries try it from the middle of the second window
/// on.
async fn asked_with(steps: &[u64], waiting: bool) -> Vec<Duration> {
    let started = Instant::now();
    let rig = reading_since(Duration::from_millis(1)).await;
    if waiting {
        let shared = Rc::clone(&rig.shared);
        prepare_a_resend(&rig);
        tokio::task::spawn_local(async move {
            tokio::time::sleep(RECEIVE_WINDOW * 3 / 2).await;
            resend_waiting(&shared).await;
        });
    }
    for step in steps {
        tokio::time::sleep_until(started + Duration::from_millis(*step)).await;
        rig.command().await;
    }
    let end = RECEIVE_WINDOW * WINDOWS + Duration::from_millis(1);
    tokio::time::sleep_until(started + end).await;
    assert_eq!(rig.double.resent().len(), usize::from(waiting));
    let mut asked = rig.double.times_of(&read());
    asked.extend(rig.double.times_of(&Call::Poll));
    asked.sort();
    asked.dedup();
    asked.into_iter().map(|at| at - started).collect()
}

/// The windows the times of the reads are compared over.
const WINDOWS: u32 = 6;

/// Commands at several places of a window, in the window after it, in a row, and
/// with next to no pause for five windows.
fn steps_of_a_person() -> Vec<Vec<u64>> {
    let without_a_pause = (1..500).map(|number| number * 20 + 1).collect();
    vec![
        vec![1],
        vec![100],
        vec![1000],
        vec![1999],
        vec![2500],
        vec![700, 1400],
        vec![100, 2100],
        vec![1999, 2001, 3999, 4001],
        vec![500, 4500, 8500],
        without_a_pause,
    ]
}

#[test]
fn no_command_moves_a_read_of_the_inbox() {
    run(async {
        let clock: Vec<Duration> = (0..=WINDOWS)
            .map(|window| RECEIVE_WINDOW * window)
            .collect();
        assert_eq!(asked_with(&[], false).await, clock);
        for steps in steps_of_a_person() {
            assert_eq!(asked_with(&steps, false).await, clock, "{steps:?}");
        }
    });
}

#[test]
fn no_command_moves_the_read_before_a_retry() {
    run(async {
        let clock = asked_with(&[], true).await;
        assert_eq!(clock.len(), 7, "{clock:?}");
        for steps in steps_of_a_person() {
            assert_eq!(asked_with(&steps, true).await, clock, "{steps:?}");
        }
    });
}

#[test]
fn the_inbox_is_read_to_empty_and_then_quietly_after_a_command_that_ended_its_read() {
    run(async {
        let rig = reading_since(Duration::from_millis(100)).await;
        rig.command().await;
        until("the next quiet read", || rig.count(&read()) == 2).await;
        assert_eq!(rig.double.calls(), [read(), Call::Poll, read()]);
    });
}

#[test]
fn a_mailbox_that_cannot_be_read_after_a_command_is_told_and_read_again_after_the_pause() {
    run(async {
        let mut rig = reading_since(Duration::from_millis(100)).await;
        rig.double.fail_the_mailbox(true);
        rig.command().await;
        until("the read after the command", || rig.count(&Call::Poll) == 1).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        let told = |state| Some(ChatEvent::Link(state));
        assert_eq!(rig.events.try_recv().ok(), told(LinkState::Unreachable));
        // The pause begins where the window of a quiet read would have ended.
        rig.double.fail_the_mailbox(false);
        until("the third read", || rig.reads() == 3).await;
        assert_eq!(gaps_of_reads(&rig)[1], RECEIVE_WINDOW + BACKOFF_START);
        // It can be read again, and that read says so.
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(rig.events.try_recv().ok(), told(LinkState::Connected));
    });
}

/// What the read after a command comes to, by what the mailbox gave: what it
/// tells of the link and the pause after its window.
struct AfterACommand {
    case: &'static str,
    /// Brings the mailbox to its state.
    mailbox: fn(&Recording),
    /// How long that lasts already at the first read.
    before: Duration,
    told: Option<LinkState>,
    pause: Duration,
}

#[test]
fn a_read_after_a_command_tells_of_the_node_only_when_the_mailbox_answered_or_failed() {
    run(async {
        let row = |case, mailbox, before, told, pause| AfterACommand {
            case,
            mailbox,
            before,
            told,
            pause,
        };
        let none = Duration::ZERO;
        let rows = [
            // The answer of the mailbox makes the failure of the queue count.
            row("answered", |_| {}, none, Some(LinkState::Partly), none),
            row(
                "failed",
                |double| double.fail_the_mailbox(true),
                none,
                Some(LinkState::Unreachable),
                BACKOFF_START,
            ),
            row(
                "not read",
                Recording::leave_the_mailbox_unread,
                none,
                None,
                none,
            ),
            row(
                "a short silence",
                Recording::silence_the_mailbox,
                none,
                None,
                none,
            ),
            row(
                "a long silence",
                Recording::silence_the_mailbox,
                SILENT_AFTER * 2,
                None,
                none,
            ),
            row(
                "a read that ran out of its time",
                |double| {
                    double.silence_the_mailbox();
                    double.poll_gives(vec![Err(timed_out())]);
                },
                none,
                None,
                none,
            ),
        ];
        for row in rows {
            let case = row.case;
            let double = Recording::default();
            double.stay_quiet();
            (row.mailbox)(&double);
            double.fail_the_first_messages(true);
            tokio::time::sleep(row.before).await;
            let mut rig = Rig::new(double);
            assert!(rig.spawn(NO_TICK));
            tokio::time::sleep(INTO).await;
            rig.command().await;
            until("the read after the command", || rig.count(&Call::Poll) == 1).await;
            tokio::time::sleep(MOMENT).await;
            assert_eq!(rig.link_told(), row.told, "{case}");
            until("the next read", || rig.reads() == 3).await;
            let waited = gaps_of_reads(&rig)[1];
            assert_eq!(waited, RECEIVE_WINDOW + row.pause, "{case}");
        }
    });
}

#[test]
fn commands_in_a_row_never_end_two_reads_with_no_whole_read_between_them() {
    run(async {
        let rig = reading_since(Duration::from_millis(100)).await;
        for _ in 0..10 {
            assert_eq!(rig.command().await, Duration::ZERO);
            // Time for the loop to be in its next quiet read.
            tokio::time::sleep(RECEIVE_WINDOW * 2 + Duration::from_millis(1)).await;
        }
        let calls = rig.double.calls();
        assert_eq!(rig.count(&read()), 11, "{calls:?}");
        assert!(
            calls
                .windows(2)
                .all(|pair| (pair[0] == Call::Poll) != (pair[1] == Call::Poll)),
            "{calls:?}"
        );
    });
}

#[test]
fn commands_that_never_leave_a_gap_do_not_keep_the_inbox_unread() {
    run(async {
        let rig = reading_since(Duration::from_millis(100)).await;
        let started = Instant::now();
        // Each command begins before the one before it ends.
        for _ in 0..20 {
            let (reply, _answer) = oneshot::channel();
            spawn(&rig.shared, reply, |_| {
                tokio::time::sleep(Duration::from_millis(1500))
            });
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let polls = rig.double.times_of(&Call::Poll);
        let mut before = started;
        for poll in &polls {
            assert!(*poll - before <= RECEIVE_WINDOW, "{polls:?}");
            before = *poll;
        }
        assert!(before - started >= Duration::from_secs(17), "{polls:?}");
    });
}

#[test]
fn after_a_command_every_message_that_waits_is_read_before_the_next_quiet_read() {
    run(async {
        let mut rig = reading_since(Duration::from_millis(100)).await;
        let message = |text: &str| {
            let bytes = Zeroizing::new(text.as_bytes().to_vec());
            Ok(Some(InboxOutcome::UnconfirmedMessage(bytes)))
        };
        rig.double.poll_gives(vec![message("one"), message("two")]);
        rig.command().await;
        until("the next quiet read", || rig.count(&read()) == 2).await;
        let taken = Call::ConfirmDelivered(INBOX);
        assert_eq!(
            rig.double.calls(),
            [
                read(),
                Call::Poll,
                taken.clone(),
                Call::Poll,
                taken,
                Call::Poll,
                read()
            ]
        );
        for text in ["one", "two"] {
            let text = MessageText::new(text.to_owned());
            assert_eq!(
                rig.events.try_recv().ok(),
                Some(ChatEvent::Unnamed { text })
            );
        }
        assert_eq!(rig.events.try_recv().ok(), None);
    });
}

#[test]
fn a_command_waits_for_a_silent_node_no_longer_than_a_window() {
    run(async {
        let rig = reading_since(Duration::from_millis(100)).await;
        rig.double.flood(Duration::from_secs(3600));
        // The first command ends the quiet read; the second one comes into the
        // read after it, which no command ends.
        rig.command().await;
        until("the read after the command", || rig.count(&Call::Poll) == 1).await;
        let waited = rig.command().await;
        assert!(waited > Duration::ZERO, "{waited:?}");
        assert!(waited <= RECEIVE_WINDOW, "{waited:?}");
    });
}

#[test]
fn a_removal_told_after_a_command_ends_the_loop() {
    run(async {
        let mut rig = reading_since(Duration::from_millis(100)).await;
        let removed = Err(HandleError::Sdk(SdkError::OwnDeviceRemoved));
        rig.double.poll_gives(vec![removed]);
        rig.command().await;
        tokio::time::sleep(RECEIVE_WINDOW * 2).await;
        assert_eq!(rig.double.calls(), [read(), Call::Poll]);
        assert_eq!(
            rig.events.try_recv().ok(),
            Some(ChatEvent::Link(LinkState::DeviceRemoved))
        );
    });
}

#[test]
fn the_rotations_and_the_renewals_of_the_runtime_end_no_read() {
    run(async {
        let double = Recording::default();
        double.stay_quiet();
        // The loop has time to see a round that would count as a command.
        double.rotations_take(Duration::from_millis(1));
        let rig = Rig::new(double);
        assert!(rig.spawn(PERIOD));
        spawn_renewals(
            &rig.shared,
            &rig.double,
            &rig.place.network,
            &rig.place.roles,
            PERIOD,
        );
        until("the third read", || rig.count(&read()) == 3).await;
        assert!(rig.count(&rotation()) > 10);
        assert!(rig.count(&Call::RenewUsername) > 10);
        // Each read had its whole window, and none had to catch up.
        let reads = rig.double.times_of(&read());
        assert_eq!(reads[1] - reads[0], RECEIVE_WINDOW);
        assert_eq!(reads[2] - reads[1], RECEIVE_WINDOW);
        assert_eq!(rig.count(&Call::Poll), 0);
    });
}

/// From now on `rig` holds a contact that something waits for.
fn prepare_a_resend(rig: &Rig) {
    if let Some(session) = rig.shared.borrow_mut().session.as_mut() {
        session.rid = Some(INBOX);
    }
    rig.double.has_to_send(&[account(1)]);
}

/// `rig` holds a contact that something waits for; one pass of the retries runs
/// in a task of its own.
fn resend_in_the_background(rig: &Rig) {
    prepare_a_resend(rig);
    let shared = Rc::clone(&rig.shared);
    tokio::task::spawn_local(async move { resend_waiting(&shared).await });
}

#[test]
fn the_retries_wait_for_the_end_of_the_quiet_read() {
    run(async {
        let started = Instant::now();
        let rig = reading_since(Duration::from_millis(100)).await;
        resend_in_the_background(&rig);
        tokio::time::sleep_until(started + NEARLY_A_WINDOW).await;
        assert_eq!(rig.double.calls(), [read()]);
        until("the resend", || !rig.double.resent().is_empty()).await;
        assert_eq!(rig.double.resent(), [key_of(&account(1))]);
    });
}

#[test]
fn a_command_that_ends_a_read_lets_no_waiting_copy_go_out_before_the_inbox_was_read() {
    run(async {
        let rig = reading_since(Duration::from_millis(100)).await;
        // The pass waits behind the quiet read, and something new is in the
        // inbox when a command ends that read.
        resend_in_the_background(&rig);
        tokio::time::sleep(Duration::from_millis(1)).await;
        let message = InboxOutcome::UnconfirmedMessage(Zeroizing::new(b"hi".to_vec()));
        rig.double.poll_gives(vec![Ok(Some(message)), Ok(None)]);
        rig.command().await;
        until("the resend", || !rig.double.resent().is_empty()).await;
        let calls = rig.double.calls();
        let resend = calls
            .iter()
            .position(|call| matches!(call, Call::Resend(_)))
            .expect("the copy went out");
        // Read to empty: the message, then nothing, right before the resend.
        assert_eq!(calls[resend - 1], Call::Poll, "{calls:?}");
        let polls = calls[..resend].iter().filter(|call| **call == Call::Poll);
        assert!(polls.count() >= 2, "{calls:?}");
        assert_eq!(rig.count(&Call::ConfirmDelivered(INBOX)), 1, "{calls:?}");
    });
}
