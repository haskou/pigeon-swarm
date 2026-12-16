// SPDX-License-Identifier: AGPL-3.0-only
//! The numbers of the room the history takes: the range of the retention and
//! how full a history is.

use super::{Fullness, KEEP_MAX, KEEP_MIN, KeepNewest, OutOfRange};

#[test]
fn a_count_is_taken_from_the_lowest_to_the_highest_and_refused_beside_them() {
    assert_eq!(KeepNewest::new(KEEP_MIN - 1), Err(OutOfRange));
    assert_eq!(KeepNewest::new(KEEP_MIN).map(KeepNewest::rows), Ok(100));
    assert_eq!(KeepNewest::new(KEEP_MAX).map(KeepNewest::rows), Ok(100_000));
    assert_eq!(KeepNewest::new(KEEP_MAX + 1), Err(OutOfRange));
    assert_eq!(KeepNewest::new(0), Err(OutOfRange));
}

#[test]
fn a_history_is_a_whole_percent_of_its_bound_rounded_down() {
    assert_eq!(Fullness::of(0, 100).percent(), 0);
    assert_eq!(Fullness::of(97, 100).percent(), 97);
    assert_eq!(Fullness::of(999, 1_000).percent(), 99);
    assert_eq!(Fullness::of(1, 1_000).percent(), 0);
    assert_eq!(Fullness::EMPTY.percent(), 0);
}

#[test]
fn a_history_at_or_over_its_bound_is_full() {
    assert_eq!(Fullness::of(100, 100).percent(), 100);
    assert_eq!(Fullness::of(101, 100).percent(), 100);
    assert_eq!(Fullness::of(u64::MAX, u64::MAX - 1).percent(), 100);
}

#[test]
fn a_history_with_no_bound_is_full_and_a_huge_one_does_not_overflow() {
    assert_eq!(Fullness::of(0, 0).percent(), 100);
    assert_eq!(Fullness::of(u64::MAX - 1, u64::MAX).percent(), 99);
}
