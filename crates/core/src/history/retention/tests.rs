// SPDX-License-Identifier: AGPL-3.0-only
//! The range of the setting and the verdict table of one chunk of the prune.

use std::time::Duration;

use super::{
    MAX_RETENTION_ROWS, MIN_RETENTION_ROWS, PRUNE_PERIOD, PruneFacts, PruneVerdict, RetentionError,
    RetentionSetting, SkipReason, prune_verdict,
};

fn setting(rows: u32) -> RetentionSetting {
    RetentionSetting::new(rows).unwrap()
}

fn facts(low: u64, next: u64) -> PruneFacts {
    PruneFacts {
        low,
        next,
        floor: None,
        unfinished_copy: false,
    }
}

fn range(verdict: PruneVerdict) -> (u64, u64) {
    match verdict {
        PruneVerdict::Prune(range) => (range.first(), range.end()),
        PruneVerdict::Skip(reason) => panic!("skipped: {reason:?}"),
    }
}

#[test]
fn the_setting_takes_100_to_100_000_rows_and_refuses_one_outside() {
    assert_eq!((MIN_RETENTION_ROWS, MAX_RETENTION_ROWS), (100, 100_000));
    assert_eq!(RetentionSetting::new(99), Err(RetentionError::OutOfRange));
    assert_eq!(setting(100).rows(), 100);
    assert_eq!(setting(100_000).rows(), 100_000);
    assert_eq!(
        RetentionSetting::new(100_001),
        Err(RetentionError::OutOfRange)
    );
    assert_eq!(RetentionSetting::new(0), Err(RetentionError::OutOfRange));
    assert_eq!(
        RetentionSetting::new(u32::MAX),
        Err(RetentionError::OutOfRange)
    );
}

#[test]
fn a_conversation_that_holds_no_more_than_the_setting_keeps_is_skipped() {
    for (low, next) in [(0, 0), (0, 99), (0, 100), (50, 150), (7, 107)] {
        assert_eq!(
            prune_verdict(setting(100), facts(low, next)),
            PruneVerdict::Skip(SkipReason::WithinSetting),
            "{low}..{next}"
        );
    }
}

#[test]
fn one_row_above_the_setting_deletes_exactly_that_row() {
    assert_eq!(range(prune_verdict(setting(100), facts(0, 101))), (0, 1));
    assert_eq!(range(prune_verdict(setting(100), facts(3, 104))), (3, 4));
}

#[test]
fn the_end_is_the_least_of_a_chunk_the_newest_rows_kept_and_the_floor() {
    let verdict = |low, next, floor| {
        prune_verdict(
            setting(100),
            PruneFacts {
                low,
                next,
                floor,
                unfinished_copy: false,
            },
        )
    };
    assert_eq!(
        range(verdict(0, 1_000, None)),
        (0, 100),
        "a chunk is 100 rows"
    );
    assert_eq!(
        range(verdict(10, 150, None)),
        (10, 50),
        "the newest 100 rows stay"
    );
    assert_eq!(
        range(verdict(0, 1_000, Some(40))),
        (0, 40),
        "the floor stops it"
    );
    assert_eq!(
        range(verdict(0, 1_000, Some(500))),
        (0, 100),
        "a floor above the chunk does not"
    );
    assert_eq!(
        range(verdict(0, 1_000, Some(100))),
        (0, 100),
        "a floor at the end of the chunk"
    );
    assert_eq!(
        range(verdict(0, 1_000, Some(99))),
        (0, 99),
        "a floor one below the chunk end"
    );
}

#[test]
fn a_floor_at_or_below_the_lowest_row_skips_and_a_floor_one_above_deletes_one_row() {
    let verdict = |floor| {
        prune_verdict(
            setting(100),
            PruneFacts {
                low: 20,
                next: 1_000,
                floor: Some(floor),
                unfinished_copy: false,
            },
        )
    };
    assert_eq!(verdict(20), PruneVerdict::Skip(SkipReason::AtFloor));
    assert_eq!(verdict(0), PruneVerdict::Skip(SkipReason::AtFloor));
    assert_eq!(range(verdict(21)), (20, 21));
}

#[test]
fn a_queued_or_pending_copy_skips_whatever_the_rest_says() {
    for (low, next, floor) in [(0, 1_000, None), (0, 1_000, Some(50)), (0, 10, None)] {
        assert_eq!(
            prune_verdict(
                setting(100),
                PruneFacts {
                    low,
                    next,
                    floor,
                    unfinished_copy: true,
                }
            ),
            PruneVerdict::Skip(SkipReason::UnfinishedCopy)
        );
    }
}

#[test]
fn the_range_reports_its_width_and_keeps_the_conversation_above_the_setting() {
    let verdict = prune_verdict(setting(100_000), facts(0, 100_250));
    let PruneVerdict::Prune(range) = verdict else {
        panic!("a conversation above the setting prunes");
    };
    assert_eq!((range.first(), range.end(), range.width()), (0, 100, 100));
    let PruneVerdict::Prune(raised) = prune_verdict(setting(100), facts(30, 150)) else {
        panic!("a conversation above the setting prunes");
    };
    assert_eq!(
        (raised.first(), raised.end(), raised.width()),
        (30, 50, 20),
        "the width is end minus first, not their sum"
    );
    let last = prune_verdict(setting(100_000), facts(250, 100_250));
    assert_eq!(
        last,
        PruneVerdict::Skip(SkipReason::WithinSetting),
        "100 000 rows are left"
    );
}

#[test]
fn indexes_near_the_top_of_u64_do_not_overflow() {
    let high = u64::MAX;
    assert_eq!(
        range(prune_verdict(setting(100), facts(high - 500, high))),
        (high - 500, high - 400)
    );
    assert_eq!(
        prune_verdict(setting(100), facts(high - 50, high)),
        PruneVerdict::Skip(SkipReason::WithinSetting)
    );
    assert_eq!(
        prune_verdict(setting(100), facts(high, 5)),
        PruneVerdict::Skip(SkipReason::WithinSetting),
        "a low above next is no rows"
    );
}

#[test]
fn the_prune_runs_once_a_day() {
    assert_eq!(PRUNE_PERIOD, Duration::from_hours(24));
}
