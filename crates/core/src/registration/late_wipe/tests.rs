// SPDX-License-Identifier: AGPL-3.0-only
//! The late rule row by row, with the times as literals: 30 days after the end of the grace a key
//! is late, a note is old after a full day, and only what was late at the note goes.

use super::{LateKeys, LateNote, LateStep, due_time_of, late_step};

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
        late_step(late(0, 0), LateNote::Absent, NOW),
        LateStep::Leave
    );
    for note in [
        LateNote::At(NOW),
        LateNote::At(NOW - 2 * DAY),
        LateNote::At(NOW + DAY),
        LateNote::Unreadable,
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
    assert_eq!(late_step(late(1, 0), LateNote::Absent, NOW), LateStep::Note);
}

#[test]
fn a_note_of_less_than_a_day_ago_waits() {
    for age in [0, 1, DAY - SECOND] {
        assert_eq!(
            late_step(late(1, 1), LateNote::At(NOW - age), NOW),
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
    assert_eq!(late_step(late(2, 2), LateNote::At(noted), NOW), wipe(false));
    assert_eq!(
        late_step(late(2, 1), LateNote::At(noted), NOW),
        wipe(true),
        "one key got late after the note"
    );
    assert_eq!(
        late_step(late(1, 0), LateNote::At(noted), NOW),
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
        late_step(late(1, 1), LateNote::At(noted), NOW),
        LateStep::Wipe { .. }
    ));
}

#[test]
fn a_note_from_the_future_or_in_another_form_counts_as_old_and_now_stands_in_for_it() {
    for note in [
        LateNote::At(NOW + 1),
        LateNote::At(NOW + DAY),
        LateNote::Unreadable,
    ] {
        assert_eq!(note.judged_at(NOW), Some(NOW), "{note:?}");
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
    assert_eq!(LateNote::Absent.judged_at(NOW), None);
    assert_eq!(LateNote::At(NOW - DAY).judged_at(NOW), Some(NOW - DAY));
    assert_eq!(LateNote::At(NOW).judged_at(NOW), Some(NOW));
}

#[test]
fn the_record_is_a_format_byte_and_the_big_endian_milliseconds() {
    let record = [1, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let time = 0x0102_0304_0506_0708;

    assert_eq!(LateNote::record_at(time), record);
    assert_eq!(LateNote::read(Some(&record)), LateNote::At(time));
    assert_eq!(LateNote::read(None), LateNote::Absent);
}

#[test]
fn a_record_of_any_other_form_is_unreadable() {
    let record = LateNote::record_at(NOW);
    let mut other_format = record.clone();
    other_format[0] = 2;
    let mut long = record.clone();
    long.push(0);
    for bytes in [&[][..], &record[..8], &long, &other_format] {
        assert_eq!(LateNote::read(Some(bytes)), LateNote::Unreadable);
    }
}
