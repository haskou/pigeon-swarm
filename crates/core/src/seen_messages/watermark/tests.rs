// SPDX-License-Identifier: AGPL-3.0-only

use pigeon_proto::directory::handle_limits::MAX_CLOCK_SKEW_SECONDS;

use super::*;
use crate::seen_messages::PER_SENDER_CAP;

const NOW_MS: u64 = 1_800_000_000_000;
const HOUR_MS: u64 = 3_600_000;
const NINETY_DAYS_MS: u64 = 90 * 24 * 3_600 * 1_000;

#[test]
fn the_constants_are_the_derived_values() {
    assert_eq!(AHEAD_LIMIT, Duration::from_millis(HOUR_MS));
    assert_eq!(AHEAD_LIMIT.as_secs(), MAX_CLOCK_SKEW_SECONDS);
    // Six times two write windows of 300 seconds.
    assert_eq!(AHEAD_LIMIT.as_secs(), 6 * 2 * 300);
    assert_eq!(WATERMARK_CAP, 65_536);
    assert_eq!(FOLD_BATCH, 4_096);
    assert_eq!(FOLD_BATCH, PER_SENDER_CAP);
}

#[test]
fn a_sender_time_of_now_plus_one_hour_is_admitted_and_one_millisecond_more_is_ahead() {
    assert_eq!(check_not_ahead(NOW_MS + HOUR_MS, NOW_MS), Ok(()));
    assert_eq!(
        check_not_ahead(NOW_MS + HOUR_MS + 1, NOW_MS),
        Err(SenderTimeRefusal::SenderTimeAhead)
    );
}

#[test]
fn a_sender_time_before_now_and_the_time_zero_are_not_ahead() {
    assert_eq!(check_not_ahead(NOW_MS, NOW_MS), Ok(()));
    assert_eq!(check_not_ahead(0, NOW_MS), Ok(()));
    assert_eq!(check_not_ahead(0, 0), Ok(()));
}

#[test]
fn the_largest_time_is_ahead_of_any_clock_that_leaves_room_for_the_limit() {
    assert_eq!(
        check_not_ahead(u64::MAX, NOW_MS),
        Err(SenderTimeRefusal::SenderTimeAhead)
    );
    // A clock so late that the sum would overflow does not wrap into a refusal of the past.
    assert_eq!(check_not_ahead(NOW_MS, u64::MAX), Ok(()));
}

#[test]
fn the_threshold_is_the_larger_of_the_watermark_and_the_floor() {
    assert_eq!(threshold(Some(5), Some(9)), Some(9));
    assert_eq!(threshold(Some(9), Some(5)), Some(9));
    assert_eq!(threshold(Some(5), None), Some(5));
    assert_eq!(threshold(None, Some(5)), Some(5));
    assert_eq!(threshold(None, None), None);
}

#[test]
fn a_sender_time_at_the_threshold_is_refused_and_one_millisecond_above_it_is_admitted() {
    assert_eq!(
        check_above_threshold(100, Some(100), None),
        Err(SenderTimeRefusal::AtOrBelowWatermark)
    );
    assert_eq!(check_above_threshold(101, Some(100), None), Ok(()));
    assert_eq!(
        check_above_threshold(100, None, Some(100)),
        Err(SenderTimeRefusal::AtOrBelowWatermark)
    );
    assert_eq!(check_above_threshold(101, None, Some(100)), Ok(()));
    assert_eq!(
        check_above_threshold(1, Some(100), None),
        Err(SenderTimeRefusal::AtOrBelowWatermark)
    );
}

#[test]
fn the_larger_of_the_two_marks_decides() {
    assert_eq!(
        check_above_threshold(150, Some(100), Some(200)),
        Err(SenderTimeRefusal::AtOrBelowWatermark)
    );
    assert_eq!(
        check_above_threshold(150, Some(200), Some(100)),
        Err(SenderTimeRefusal::AtOrBelowWatermark)
    );
    assert_eq!(check_above_threshold(201, Some(100), Some(200)), Ok(()));
    assert_eq!(check_above_threshold(201, Some(200), Some(100)), Ok(()));
}

#[test]
fn with_no_mark_set_every_sender_time_is_admitted_the_time_zero_included() {
    assert_eq!(check_above_threshold(0, None, None), Ok(()));
    assert_eq!(check_above_threshold(1, None, None), Ok(()));
}

#[test]
fn a_mark_is_raised_only_above_what_it_stands_at_and_never_to_zero() {
    assert_eq!(raised(None, 7), Some(7));
    assert_eq!(raised(Some(6), 7), Some(7));
    assert_eq!(raised(Some(7), 7), None);
    assert_eq!(raised(Some(8), 7), None);
    assert_eq!(raised(None, 0), None);
    assert_eq!(raised(Some(0), 0), None);
}

#[test]
fn a_watermark_folds_at_exactly_ninety_days_and_not_a_millisecond_before() {
    let watermark = 1_000_000;
    assert!(!is_foldable(watermark, watermark + NINETY_DAYS_MS - 1));
    assert!(is_foldable(watermark, watermark + NINETY_DAYS_MS));
    assert!(is_foldable(watermark, watermark + NINETY_DAYS_MS + 1));
    assert!(!is_foldable(u64::MAX, u64::MAX));
}

#[test]
fn a_fold_takes_the_smallest_by_value_then_by_name() {
    let mut watermarks: Vec<(u64, u32)> = (0..FOLD_BATCH + 10)
        .map(|index| (1_000 + u64::try_from(index).unwrap(), u32::MAX))
        .collect();
    // Two equal values at the border: the lower name goes into the batch.
    let border = 1_000 + u64::try_from(FOLD_BATCH).unwrap() - 1;
    watermarks[FOLD_BATCH - 1] = (border, 2);
    watermarks[FOLD_BATCH] = (border, 1);

    let victims = fold_victims(&watermarks);

    assert_eq!(victims.len(), FOLD_BATCH);
    assert!(victims.contains(&FOLD_BATCH));
    assert!(!victims.contains(&(FOLD_BATCH - 1)));
    assert!(victims.iter().all(|&index| watermarks[index].0 <= border));
}

#[test]
fn a_fold_of_fewer_watermarks_than_a_batch_takes_all_of_them() {
    let watermarks = [(30, 0_u8), (10, 1), (20, 2)];
    let mut victims = fold_victims(&watermarks);
    assert_eq!(victims.first(), Some(&1));
    victims.sort_unstable();
    assert_eq!(victims, [0, 1, 2]);
    assert_eq!(fold_victims::<u8>(&[]), Vec::<usize>::new());
}

#[test]
fn a_lost_mark_is_repaired_to_now_plus_the_ahead_limit_and_covers_every_admitted_sender_time() {
    let now_ms = 1_700_000_000_000;
    let repaired = repaired_mark(now_ms);
    assert_eq!(repaired, now_ms + 3_600_000);
    assert!(check_not_ahead(repaired, now_ms).is_ok());
    assert_eq!(
        check_above_threshold(repaired, Some(repaired), None),
        Err(SenderTimeRefusal::AtOrBelowWatermark),
        "the latest sender time that is not ahead is refused"
    );
    assert_eq!(repaired_mark(u64::MAX), u64::MAX, "no overflow");
}
