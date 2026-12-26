// SPDX-License-Identifier: AGPL-3.0-only
//! The late rule row by row, with the times as literals: 30 days after the end of the grace a key
//! is late, a note is old after a full day, and only what was late at the note goes.

use super::{LateKeys, LateStep, NotedTime, due_time_of, judged_at, late_step};

const SECOND: u64 = 1_000;
const DAY: u64 = 86_400 * SECOND;
/// A time in Unix milliseconds with a fraction of a second.
const NOW: u64 = 1_800_000_000_123;

fn late(now: usize, at_note: usize) -> LateKeys {
    LateKeys { now, at_note }
}

#[test]
fn a_key_is_late_30_days_after_it_was_due() {
    assert_eq!(due_time_of(NOW), Some(NOW - 30 * DAY));
    assert_eq!(due_time_of(30 * DAY), Some(0));
    assert_eq!(
        due_time_of(30 * DAY - 1),
        None,
        "no key was due before 1970"
    );
}

#[test]
fn with_no_late_key_the_note_goes_and_nothing_else_happens() {
    assert_eq!(
        late_step(late(0, 0), NotedTime::Absent, NOW),
        LateStep::Leave
    );
    for note in [
        NotedTime::At(NOW),
        NotedTime::At(NOW - 2 * DAY),
        NotedTime::At(NOW + DAY),
        NotedTime::Unreadable,
    ] {
        assert_eq!(
            late_step(late(0, 0), note, NOW),
            LateStep::Forget,
            "{note:?}"
        );
    }
}

#[test]
fn the_first_late_key_is_noted() {
    assert_eq!(
        late_step(late(1, 0), NotedTime::Absent, NOW),
        LateStep::Note
    );
}

#[test]
fn a_note_of_less_than_a_day_ago_waits() {
    for age in [0, 1, DAY - SECOND] {
        assert_eq!(
            late_step(late(1, 1), NotedTime::At(NOW - age), NOW),
            LateStep::Leave,
            "{age} ms"
        );
    }
}

#[test]
fn a_note_of_a_full_day_ago_wipes_what_was_late_at_its_time() {
    let noted = NOW - DAY;
    let wipe = |note_again| LateStep::Wipe {
        late_at: noted,
        note_again,
    };
    assert_eq!(
        late_step(late(2, 2), NotedTime::At(noted), NOW),
        wipe(false)
    );
    assert_eq!(
        late_step(late(2, 1), NotedTime::At(noted), NOW),
        wipe(true),
        "one key got late after the note"
    );
    assert_eq!(
        late_step(late(1, 0), NotedTime::At(noted), NOW),
        wipe(true),
        "none of them was late at the note"
    );
}

#[test]
fn the_age_of_a_note_is_counted_in_whole_seconds() {
    // Both times are cut to their second, as the time of the last look is.
    let noted = NOW + 800 - DAY;
    assert_eq!(noted % SECOND, 923);
    assert!(matches!(
        late_step(late(1, 1), NotedTime::At(noted), NOW),
        LateStep::Wipe { .. }
    ));
}

#[test]
fn a_note_from_the_future_or_in_another_form_counts_as_old_and_now_stands_in_for_it() {
    for note in [
        NotedTime::At(NOW + 1),
        NotedTime::At(NOW + DAY),
        NotedTime::Unreadable,
    ] {
        assert_eq!(judged_at(note, NOW), Some(NOW), "{note:?}");
        assert_eq!(
            late_step(late(1, 1), note, NOW),
            LateStep::Wipe {
                late_at: NOW,
                note_again: false
            },
            "{note:?}"
        );
    }
}

#[test]
fn a_note_is_judged_at_its_own_time() {
    assert_eq!(judged_at(NotedTime::Absent, NOW), None);
    assert_eq!(judged_at(NotedTime::At(NOW - DAY), NOW), Some(NOW - DAY));
    assert_eq!(judged_at(NotedTime::At(NOW), NOW), Some(NOW));
}
