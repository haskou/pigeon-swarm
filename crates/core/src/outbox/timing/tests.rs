// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule, the jitter range and the age limit, with an injected draw: no
//! test fixes the jitter at zero.

use super::*;
use crate::outbox::settings::OutboxValues;

fn settings(change: impl FnOnce(&mut OutboxValues)) -> OutboxSettings {
    let mut values = OutboxValues::default();
    change(&mut values);
    OutboxSettings::new(values).expect("valid settings")
}

/// The wait of a first copy that a node took at `sent_at`.
fn first(settings: &OutboxSettings, sent_at: u64) -> AckWait {
    settings.ack_wait(Round::First, sent_at, sent_at)
}

/// The draw that always answers the top of its range.
fn top(bound: u64) -> u64 {
    bound - 1
}

/// The draw that always answers the bottom of its range.
fn bottom(_bound: u64) -> u64 {
    0
}

#[test]
fn the_waits_double_from_30_seconds_up_to_16_minutes_with_the_top_of_the_jitter() {
    let defaults = OutboxSettings::default();
    let waits: Vec<u64> = (0..8)
        .map(|attempt| defaults.next_attempt(attempt, top).as_secs())
        .collect();
    assert_eq!(waits, [30, 60, 120, 240, 480, 960, 960, 960]);
}

#[test]
fn the_bottom_of_the_jitter_keeps_half_of_the_wait_at_50_percent() {
    let defaults = OutboxSettings::default();
    let waits: Vec<u64> = (0..7)
        .map(|attempt| defaults.next_attempt(attempt, bottom).as_secs())
        .collect();
    assert_eq!(waits, [15, 30, 60, 120, 240, 480, 480]);
}

#[test]
fn the_jitter_share_of_10_percent_keeps_nine_tenths() {
    let tenth = settings(|v| v.jitter_percent = 10);
    assert_eq!(tenth.next_attempt(0, bottom), Duration::from_secs(27));
    assert_eq!(tenth.next_attempt(0, top), Duration::from_secs(30));
}

#[test]
fn the_draw_is_asked_for_the_width_of_the_jitter_range_plus_one() {
    let mut asked = 0;
    let defaults = OutboxSettings::default();
    let _ = defaults.next_attempt(0, |bound| {
        asked = bound;
        0
    });
    // 30 s with 50 % jitter: 15 000 ms wide, 15 001 values.
    assert_eq!(asked, 15_001);
}

#[test]
fn a_draw_above_its_range_is_cut_to_the_top() {
    let defaults = OutboxSettings::default();
    assert_eq!(
        defaults.next_attempt(0, |_| u64::MAX),
        Duration::from_secs(30)
    );
}

#[test]
fn a_wait_below_the_floor_is_raised_to_5_seconds() {
    let floor = settings(|v| {
        v.first_delay = MIN_ATTEMPT_DELAY;
        v.max_delay = MIN_ATTEMPT_DELAY;
    });
    assert_eq!(floor.next_attempt(0, bottom), MIN_ATTEMPT_DELAY);
    assert_eq!(floor.next_attempt(3, bottom), MIN_ATTEMPT_DELAY);
}

#[test]
fn a_factor_of_4_grows_four_fold_and_stops_at_the_longest_delay() {
    let four = settings(|v| {
        v.factor = 4;
        v.max_delay = Duration::from_secs(400);
    });
    let waits: Vec<u64> = (0..5)
        .map(|attempt| four.next_attempt(attempt, top).as_secs())
        .collect();
    assert_eq!(waits, [30, 120, 400, 400, 400]);
}

#[test]
fn a_huge_attempt_count_does_not_overflow() {
    let defaults = OutboxSettings::default();
    assert_eq!(
        defaults.next_attempt(u32::MAX, top),
        Duration::from_mins(16)
    );
}

#[test]
fn every_draw_lands_in_the_jitter_range_and_never_under_the_floor() {
    let defaults = OutboxSettings::default();
    for attempt in 0..8 {
        let longest = defaults.unjittered_delay(attempt);
        let shortest = longest / 2;
        for step in [0_u64, 1, 7, 1000, 14_999] {
            let wait = defaults.next_attempt(attempt, |bound| step.min(bound - 1));
            assert!(
                wait >= shortest && wait <= longest,
                "{attempt} {step}: {wait:?}"
            );
            assert!(wait >= MIN_ATTEMPT_DELAY);
        }
    }
}

#[test]
fn a_copy_expires_at_exactly_its_maximum_age() {
    let defaults = OutboxSettings::default();
    let week = 7 * 86_400;
    assert!(!defaults.is_expired(1000, 1000 + week - 1));
    assert!(defaults.is_expired(1000, 1000 + week));
    assert!(defaults.is_expired(1000, 1000 + week + 1));
}

#[test]
fn a_copy_queued_in_the_future_within_the_longest_delay_is_not_expired() {
    let defaults = OutboxSettings::default();
    let reach = defaults.max_delay().as_secs();
    assert!(!defaults.is_expired(5000 + reach, 5000));
    assert!(!defaults.is_expired(5001, 5000));
}

#[test]
fn a_copy_queued_beyond_the_clock_plus_the_longest_delay_is_expired() {
    let defaults = OutboxSettings::default();
    let reach = defaults.max_delay().as_secs();
    assert!(defaults.is_expired(5000 + reach + 1, 5000));
    assert!(defaults.is_expired(u64::MAX, 0));
}

#[test]
fn the_age_limit_is_the_setting_and_not_a_fixed_week() {
    let hour = settings(|v| v.max_age = Duration::from_hours(1));
    assert!(!hour.is_expired(0, 3599));
    assert!(hour.is_expired(0, 3600));
}

#[test]
fn the_wait_before_a_reseal_ends_at_exactly_the_setting() {
    let defaults = OutboxSettings::default();
    let wait = 72 * 3600;
    assert!(!defaults.is_reseal_due(first(&defaults, 1000), 1000 + wait - 1));
    assert!(defaults.is_reseal_due(first(&defaults, 1000), 1000 + wait));
    assert!(defaults.is_reseal_due(first(&defaults, 1000), 1000 + wait + 1));
}

#[test]
fn the_reseal_wait_is_the_setting_and_not_a_fixed_three_days() {
    let hour = settings(|v| v.reseal_wait = Duration::from_hours(1));
    assert!(!hour.is_reseal_due(first(&hour, 0), 3599));
    assert!(hour.is_reseal_due(first(&hour, 0), 3600));
}

#[test]
fn a_copy_taken_in_the_future_within_the_longest_delay_still_waits() {
    let defaults = OutboxSettings::default();
    let reach = defaults.max_delay().as_secs();
    assert!(!defaults.is_reseal_due(first(&defaults, 5000 + reach), 5000));
    assert!(!defaults.is_reseal_due(first(&defaults, 5001), 5000));
}

#[test]
fn a_copy_taken_beyond_the_clock_plus_the_longest_delay_counts_as_waited() {
    let defaults = OutboxSettings::default();
    let reach = defaults.max_delay().as_secs();
    assert!(defaults.is_reseal_due(first(&defaults, 5000 + reach + 1), 5000));
    assert!(defaults.is_reseal_due(first(&defaults, u64::MAX), 0));
}

#[test]
fn a_reseal_is_due_at_the_sent_time_plus_the_wait_in_milliseconds() {
    let defaults = OutboxSettings::default();
    let wait_ms = 72 * 3600 * 1000;
    // Sent at second 1000, a moment after it: the wait runs to second 1000 + 72 h.
    assert_eq!(
        defaults.reseal_due_ms(first(&defaults, 1000), 1_000_500),
        1_000_000 + wait_ms
    );
    assert_eq!(
        defaults.reseal_due_ms(first(&defaults, 1000), 1_000_000),
        1_000_000 + wait_ms
    );
}

#[test]
fn a_reseal_whose_wait_is_over_is_due_now() {
    let defaults = OutboxSettings::default();
    let wait = 72 * 3600;
    let now_ms = (1000 + wait) * 1000 + 250;
    assert_eq!(
        defaults.reseal_due_ms(first(&defaults, 1000), now_ms),
        now_ms
    );
    assert_eq!(
        defaults.reseal_due_ms(first(&defaults, 1000), now_ms - 251),
        (1000 + wait) * 1000,
        "one second short: the wait still runs"
    );
}

#[test]
fn a_reseal_of_a_copy_taken_beyond_the_clock_is_due_now() {
    let defaults = OutboxSettings::default();
    let reach = defaults.max_delay().as_secs();
    assert_eq!(
        defaults.reseal_due_ms(first(&defaults, 5000 + reach + 1), 5_000_000),
        5_000_000
    );
    assert_eq!(defaults.reseal_due_ms(first(&defaults, u64::MAX), 0), 0);
}

#[test]
fn the_reseal_time_follows_the_wait_setting_and_never_overflows() {
    let defaults = OutboxSettings::default();
    let hour = settings(|v| v.reseal_wait = Duration::from_hours(1));
    assert_eq!(
        hour.reseal_due_ms(first(&hour, 10), 10_000),
        10_000 + 3_600_000
    );
    assert_eq!(
        defaults.reseal_due_ms(first(&defaults, u64::MAX / 1000), u64::MAX),
        u64::MAX,
        "a time past the largest one is the largest one"
    );
}

#[test]
fn the_due_time_of_a_copy_is_one_wait_after_it_was_taken_and_of_a_reseal_two_after_the_text() {
    let defaults = OutboxSettings::default();
    let wait = 72 * 3600;
    let written = 1_800_000_000;
    for (what, round, sent_at, due_at) in [
        (
            "a first copy taken with its text",
            Round::First,
            written,
            written + wait,
        ),
        (
            "a first copy taken late counts from the take",
            Round::First,
            written + wait,
            written + 2 * wait,
        ),
        (
            "a first copy never waits for two waits after the text",
            Round::First,
            written - 5,
            written - 5 + wait,
        ),
        (
            "a reseal taken one second before one wait after the text",
            Round::Reseal,
            written + wait - 1,
            written + 2 * wait,
        ),
        (
            "a reseal taken at one wait after the text",
            Round::Reseal,
            written + wait,
            written + 2 * wait,
        ),
        (
            "a reseal taken one second after one wait after the text",
            Round::Reseal,
            written + wait + 1,
            written + 2 * wait + 1,
        ),
        (
            "a reseal taken with the clock set back before the text",
            Round::Reseal,
            written - 100,
            written + 2 * wait,
        ),
        (
            "a time past the largest one is the largest one",
            Round::Reseal,
            u64::MAX,
            u64::MAX,
        ),
    ] {
        let copy = defaults.ack_wait(round, written, sent_at);

        assert_eq!(copy, AckWait { sent_at, due_at }, "{what}");
        if due_at < u64::MAX {
            assert!(!defaults.is_reseal_due(copy, due_at - 1), "{what}");
            assert!(defaults.is_reseal_due(copy, due_at), "{what}");
            assert!(defaults.is_reseal_due(copy, due_at + 1), "{what}");
        }
    }
}

#[test]
fn the_due_time_of_a_copy_a_node_took_does_not_move_with_the_setting() {
    let taken = first(&OutboxSettings::default(), 1000);
    let hour = settings(|v| v.reseal_wait = Duration::from_hours(1));

    assert!(!hour.is_reseal_due(taken, 1000 + 3600));
    assert!(!hour.is_reseal_due(taken, 1000 + 72 * 3600 - 1));
    assert!(hour.is_reseal_due(taken, 1000 + 72 * 3600));
    assert_eq!(
        hour.reseal_due_ms(taken, 1_000_000),
        (1000 + 72 * 3600) * 1000
    );
}

#[test]
fn a_reseal_waits_two_waits_after_its_text_until_the_clock_is_set_back_beyond_the_longest_delay() {
    let defaults = OutboxSettings::default();
    let reach = defaults.max_delay().as_secs();
    let wait = 72 * 3600;
    let written = 1_800_000_000;
    let taken = defaults.ack_wait(Round::Reseal, written, written + wait - 1);

    assert!(!defaults.is_reseal_due(taken, taken.sent_at - reach));
    assert!(defaults.is_reseal_due(taken, taken.sent_at - reach - 1));
    assert_eq!(
        defaults.reseal_due_ms(taken, (written + wait) * 1000),
        (written + 2 * wait) * 1000
    );
}

#[test]
fn a_text_is_past_its_lifetime_at_exactly_the_age_limit_plus_the_reseal_wait() {
    let defaults = OutboxSettings::default();
    let bound = 7 * 86_400 + 72 * 3600;
    assert!(!defaults.is_past_lifetime(1000, 1000 + bound - 1));
    assert!(defaults.is_past_lifetime(1000, 1000 + bound));
    let short = settings(|v| {
        v.max_age = Duration::from_hours(2);
        v.reseal_wait = Duration::from_hours(1);
    });
    assert!(!short.is_past_lifetime(0, 3 * 3600 - 1));
    assert!(short.is_past_lifetime(0, 3 * 3600));
}

#[test]
fn a_text_written_beyond_the_clock_plus_the_longest_delay_is_past_its_lifetime() {
    let defaults = OutboxSettings::default();
    let reach = defaults.max_delay().as_secs();
    assert!(!defaults.is_past_lifetime(5000 + reach, 5000));
    assert!(defaults.is_past_lifetime(5000 + reach + 1, 5000));
}

#[test]
fn a_taken_copy_may_be_sealed_again_in_its_first_round_until_its_age_limit() {
    let defaults = OutboxSettings::default();
    let limit = 7 * 86_400;
    let reach = defaults.max_delay().as_secs();
    for (round, sent_at, now, may) in [
        (Round::First, 1000, 1000 + limit - 1, true),
        (Round::First, 1000, 1000 + limit, false),
        (Round::First, 5000 + reach, 5000, true),
        (Round::First, 5000 + reach + 1, 5000, false),
        (Round::Reseal, 1000, 1000, false),
        (Round::Reseal, 1000, 1000 + limit, false),
    ] {
        assert_eq!(
            defaults.may_seal_again(round, sent_at, now),
            may,
            "{round:?} sent at {sent_at}, now {now}"
        );
    }
}

#[test]
fn a_first_copy_is_due_early_between_its_due_time_and_the_end_of_its_own_wait() {
    let settings = OutboxSettings::default();
    let wait = settings.reseal_wait().as_secs();
    let moved = AckWait {
        sent_at: 1000,
        due_at: 2000,
    };
    for (now, early) in [
        (1999, false),
        (2000, true),
        (1000 + wait - 1, true),
        (1000 + wait, false),
    ] {
        assert_eq!(
            settings.is_due_early(Round::First, moved, now),
            early,
            "{now}"
        );
        assert!(!settings.is_due_early(Round::Reseal, moved, now), "{now}");
    }
    let own = first(&settings, 1000);
    for now in [1000 + wait - 1, 1000 + wait, 1000 + wait + 1] {
        assert!(!settings.is_due_early(Round::First, own, now), "{now}");
    }
}

#[test]
fn a_copy_taken_beyond_the_clock_plus_the_longest_delay_is_due_and_not_early() {
    let settings = OutboxSettings::default();
    let reach = settings.max_delay().as_secs();
    let moved = AckWait {
        sent_at: 5000 + reach + 1,
        due_at: 5000,
    };
    assert!(settings.is_reseal_due(moved, 5000));
    assert!(!settings.is_due_early(Round::First, moved, 5000));
}
