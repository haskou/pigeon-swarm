// SPDX-License-Identifier: AGPL-3.0-only
//! How the loop reads while the node cannot be reached: it waits for the answer
//! that is on its way, and pauses only after a read that has its end.

use super::partly::timed_out;
use super::person::{reading_since, resend_in_the_background, retry_in_ticks};
use super::silent::{INTO, MOMENT, gaps_of_reads, times_of_reads};
use super::*;
use crate::backend::chat::timing::SILENT_AFTER;

/// When the loop reads again after the first window failed.
const FIRST: Duration = Duration::from_secs(3);

/// A rig whose mailbox fails from its first window on, just after the bar said
/// it, and the time of its first read.
async fn away() -> (Rig, Instant) {
    let began = Instant::now();
    let mut rig = reading_since(INTO).await;
    rig.double.fail_the_mailbox(true);
    tokio::time::sleep(RECEIVE_WINDOW).await;
    assert_eq!(rig.link_told(), Some(LinkState::Unreachable));
    (rig, began)
}

/// The time between each two reads of `rig`, in seconds.
fn seconds_between_reads(rig: &Rig) -> Vec<f64> {
    gaps_of_reads(rig)
        .iter()
        .map(Duration::as_secs_f64)
        .collect()
}

#[test]
fn a_read_that_is_out_for_20_seconds_is_asked_for_in_each_window_until_it_connects() {
    run(async {
        let (mut rig, began) = away().await;
        let answer = began + FIRST + Duration::from_secs(20) + MOMENT;
        rig.double.the_next_read_ends_at(answer, false);
        tokio::time::sleep_until(answer).await;
        assert!(rig.events.try_recv().is_err());
        tokio::time::sleep(MOMENT).await;
        assert_eq!(rig.link_told(), Some(LinkState::Connected));
        until("the next quiet read", || rig.count(&read()) == 2).await;
        let windows = (0..=11).map(|window| FIRST + RECEIVE_WINDOW * window);
        let wanted: Vec<Duration> = std::iter::once(Duration::ZERO).chain(windows).collect();
        assert_eq!(times_of_reads(&rig), wanted);
        assert!(rig.events.try_recv().is_err());
    });
}

#[test]
fn a_node_that_refuses_is_asked_again_after_pauses_that_grow_to_30_seconds() {
    run(async {
        let (mut rig, _) = away().await;
        tokio::time::sleep(Duration::from_secs(110)).await;
        // Each pause begins where the window of the read before it ends.
        let wanted = [1, 2, 4, 8, 16, 30, 30].map(|pause| f64::from(2 + pause));
        assert_eq!(seconds_between_reads(&rig), wanted);
        assert!(rig.events.try_recv().is_err());
    });
}

#[test]
fn windows_that_a_read_outlives_do_not_shorten_the_pause_after_it_fails() {
    run(async {
        let (rig, began) = away().await;
        // The read at 23 seconds has its end 5 seconds later, and fails.
        tokio::time::sleep_until(began + Duration::from_secs(20)).await;
        let end = began + Duration::from_secs(28);
        rig.double.the_next_read_ends_at(end, true);
        tokio::time::sleep_until(began + Duration::from_secs(46)).await;
        let wanted = [3, 4, 6, 10, 2, 2, 18].map(f64::from);
        assert_eq!(seconds_between_reads(&rig), wanted);
    });
}

#[test]
fn an_answer_of_the_mailbox_is_told_while_the_first_messages_are_still_waited_for() {
    run(async {
        let (mut rig, began) = away().await;
        rig.double
            .the_next_read_ends_at(began + Duration::from_hours(1), false);
        tokio::time::sleep_until(began + Duration::from_secs(10)).await;
        assert!(rig.events.try_recv().is_err());
        rig.double.fail_the_mailbox(false);
        rig.double.silence_the_first_messages();
        tokio::time::sleep(RECEIVE_WINDOW).await;
        assert_eq!(rig.link_told(), Some(LinkState::Connected));
        assert!(rig.events.try_recv().is_err());
    });
}

#[test]
fn reads_that_run_out_of_their_time_are_made_again_in_each_window_with_no_pause() {
    run(async {
        // No answer and no failure, until the limit of the app says it.
        let mut rig = reading_since(INTO).await;
        rig.double.silence_the_mailbox();
        tokio::time::sleep(SILENT_AFTER + RECEIVE_WINDOW).await;
        assert_eq!(rig.link_told(), Some(LinkState::Unreachable));
        let before = rig.reads();
        rig.double.poll_gives(
            std::iter::repeat_with(|| Err(timed_out()))
                .take(100)
                .collect(),
        );
        tokio::time::sleep(Duration::from_mins(2)).await;
        assert_eq!(rig.reads() - before, 60);
        assert_eq!(gaps_of_reads(&rig)[before..], [RECEIVE_WINDOW; 59]);
        assert!(rig.events.try_recv().is_err());
    });
}

/// The times of the reads of the first 40 seconds, when the person gives a
/// command at each of `steps`, in milliseconds. The node refuses, or with `slow`
/// it answers after 20 seconds.
async fn times_with(steps: &[u64], slow: bool) -> Vec<Duration> {
    let (rig, began) = away().await;
    if slow {
        let answer = began + FIRST + Duration::from_secs(20) + MOMENT;
        rig.double.the_next_read_ends_at(answer, false);
    }
    for step in steps {
        tokio::time::sleep_until(began + Duration::from_millis(*step)).await;
        rig.command().await;
    }
    tokio::time::sleep_until(began + Duration::from_secs(40) + MOMENT).await;
    let mut times = times_of_reads(&rig);
    times.dedup();
    times
}

#[test]
fn no_command_moves_a_read_while_the_node_cannot_be_reached() {
    run(async {
        for slow in [false, true] {
            let clock = times_with(&[], slow).await;
            assert!(clock.len() >= 5, "{clock:?}");
            for steps in [
                vec![2500],
                vec![3500],
                vec![3500, 5500, 7500],
                vec![4999, 5001, 9000, 21_000],
                (110..990).map(|number| number * 20 + 1).collect(),
            ] {
                assert_eq!(times_with(&steps, slow).await, clock, "{slow} {steps:?}");
            }
        }
    });
}

#[test]
fn a_command_that_ends_the_read_before_a_resend_shortens_no_pause() {
    run(async {
        // The loop pauses from 15 to 23 seconds, and the retries read at 15.5. The
        // step, and the next read, in milliseconds.
        for (step, next) in [
            (16_000, 23_000),
            (17_400, 23_000),
            (22_000, 23_500),
            (22_900, 23_500),
            (23_200, 23_500),
        ] {
            let (rig, began) = away().await;
            tokio::time::sleep_until(began + Duration::from_millis(15_500)).await;
            rig.double
                .the_next_read_ends_at(began + Duration::from_hours(1), false);
            resend_in_the_background(&rig);
            tokio::time::sleep_until(began + Duration::from_millis(step)).await;
            assert_eq!(rig.command().await, Duration::ZERO, "{step}");
            tokio::time::sleep_until(began + Duration::from_secs(24)).await;
            let wanted = [0, 3_000, 7_000, 13_000, 15_500, next].map(Duration::from_millis);
            assert_eq!(times_of_reads(&rig), wanted, "{step}");
        }
    });
}

#[test]
fn a_pass_after_one_that_a_command_ended_waits_for_no_loop_that_pauses_or_is_over() {
    run(async {
        for pauses in [true, false] {
            // The loop pauses from 43 to 73 seconds; the other rig has none.
            let (rig, began) = if pauses {
                away().await
            } else {
                (Rig::new(Recording::default()), Instant::now())
            };
            let at = |milliseconds| began + Duration::from_millis(milliseconds);
            tokio::time::sleep_until(at(45_000)).await;
            rig.double
                .the_next_read_ends_at(began + Duration::from_hours(1), false);
            retry_in_ticks(&rig);
            tokio::time::sleep_until(at(57_500)).await;
            assert_eq!(rig.command().await, Duration::ZERO, "{pauses}");
            tokio::time::sleep_until(at(72_000)).await;
            let mut polls = rig.double.times_of(&Call::Poll);
            polls.retain(|poll| *poll >= at(45_000));
            assert_eq!(polls, [at(45_000), at(59_000)], "{pauses}");
        }
    });
}

#[test]
fn a_command_is_answered_at_once_while_a_read_is_out() {
    run(async {
        let (rig, began) = away().await;
        rig.double
            .the_next_read_ends_at(began + Duration::from_secs(23), false);
        tokio::time::sleep_until(began + FIRST + INTO).await;
        assert_eq!(rig.count(&Call::Poll), 1);
        assert_eq!(rig.command().await, Duration::ZERO);
    });
}
