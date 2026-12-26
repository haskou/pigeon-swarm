// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of a noted time, written out, and what each of the two steps reads from them.

use std::time::Duration;

use super::{
    super::{
        clock_ahead::{AheadStep, ahead_step},
        late_wipe::{LateKeys, LateStep, late_step},
    },
    NotedTime,
};

const TIME: u64 = 1_800_000_000_123;
const BYTES: [u8; 9] = [1, 0x00, 0x00, 0x01, 0xA3, 0x18, 0x5C, 0x50, 0x7B];

const fn after(days: u64) -> u64 {
    TIME + Duration::from_hours(days * 24).as_secs() * 1_000
}

#[test]
fn both_records_are_read_from_the_same_nine_bytes() {
    let late = LateKeys { now: 1, at_note: 1 };
    let wipe = LateStep::Wipe {
        late_at: TIME,
        note_again: false,
    };

    assert_eq!(NotedTime::record_at(TIME), BYTES);
    let noted = NotedTime::read(Some(&BYTES));
    assert_eq!(noted, NotedTime::At(TIME));
    assert_eq!(late_step(late, noted, after(1)), wipe);
    assert_eq!(ahead_step(true, noted, Some(after(30))), AheadStep::Act);
    let short = ahead_step(true, noted, Some(after(30) - 1));
    assert_eq!(short, AheadStep::Leave);
}

#[test]
fn a_profile_without_the_record_noted_nothing() {
    assert_eq!(NotedTime::read(None), NotedTime::Absent);
}

#[test]
fn a_record_of_any_other_length_or_format_is_unreadable() {
    let mut long = BYTES.to_vec();
    long.push(0);
    for bytes in [&[][..], &BYTES[..1], &BYTES[..8], &long] {
        assert_eq!(NotedTime::read(Some(bytes)), NotedTime::Unreadable);
    }
    for format in [0, 2, 255] {
        let mut other = BYTES;
        other[0] = format;
        assert_eq!(NotedTime::read(Some(&other)), NotedTime::Unreadable);
    }
}
