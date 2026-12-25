// SPDX-License-Identifier: AGPL-3.0-only
//! The rows A0 to A4, with the times as literals, and the strict record of the mark.

use super::{AheadMark, AheadStep, ahead_step};

const DAY: u64 = 86_400_000;
/// A time in Unix milliseconds with a fraction of a second.
const NOW: u64 = 1_800_000_000_123;

#[test]
fn every_row_of_the_table() {
    use AheadMark::{Absent, At, Unreadable};
    use AheadStep::{Act, Forget, Leave, Mark};

    let time = Some(NOW);
    let old = At(NOW - 30 * DAY);
    for (row, is_ahead, mark, now, step) in [
        ("A0", true, Absent, None, Leave),
        ("A0", true, At(0), None, Leave),
        ("A0", true, Unreadable, None, Leave),
        ("A0", false, old, None, Leave),
        ("A1, no mark", false, Absent, time, Leave),
        ("A1, a young mark", false, At(NOW), time, Forget),
        ("A1, an old mark", false, old, time, Forget),
        ("A1, a mark of later", false, At(NOW + 1), time, Forget),
        ("A1, another form", false, Unreadable, time, Forget),
        ("A2, no mark", true, Absent, time, Mark),
        ("A2, a millisecond later", true, At(NOW + 1), time, Mark),
        ("A2, much later", true, At(u64::MAX), time, Mark),
        ("A2, another form", true, Unreadable, time, Mark),
        ("A3, marked now", true, At(NOW), time, Leave),
        ("A3, 1 ms short", true, At(NOW - 30 * DAY + 1), time, Leave),
        ("A4, 30 days", true, old, time, Act),
        ("A4, longer", true, At(0), time, Act),
    ] {
        assert_eq!(ahead_step(is_ahead, mark, now), step, "{row}");
    }
}

#[test]
fn the_record_is_a_format_byte_and_the_big_endian_milliseconds() {
    let record = [1, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let time = 0x0102_0304_0506_0708;

    assert_eq!(AheadMark::record_at(time), record);
    assert_eq!(AheadMark::read(Some(&record)), AheadMark::At(time));
    assert_eq!(AheadMark::read(None), AheadMark::Absent);
}

#[test]
fn a_record_of_any_other_length_or_format_is_unreadable() {
    let record = AheadMark::record_at(NOW);
    let mut long = record.clone();
    long.push(0);
    for bytes in [&[][..], &record[..1], &record[..8], &long] {
        assert_eq!(AheadMark::read(Some(bytes)), AheadMark::Unreadable);
    }
    for format in [0, 2, 255] {
        let mut other = record.clone();
        other[0] = format;
        assert_eq!(AheadMark::read(Some(&other)), AheadMark::Unreadable);
    }
}
