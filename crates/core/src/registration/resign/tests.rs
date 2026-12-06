// SPDX-License-Identifier: AGPL-3.0-only
//! The window and the numbers of a re-sign, on values: what is answered, what
//! is not, and which reason each refusal names.

use super::{
    Numbers, RESIGN_WINDOW, ResignRefusal, SignedFloor, Stale, after_stale, bundle_numbers, decide,
    successor,
};

const fn floor(bundle_version: u64, batch_sequence: u64) -> SignedFloor {
    SignedFloor {
        bundle_version,
        batch_sequence,
    }
}

#[test]
fn a_floor_above_what_was_signed_is_answered_one_above_the_floor() {
    assert_eq!(after_stale(10, Some(15)), Ok(16));
}

#[test]
fn a_floor_at_the_end_of_the_window_is_answered() {
    assert_eq!(
        after_stale(10, Some(10 + RESIGN_WINDOW)),
        Ok(10 + RESIGN_WINDOW + 1)
    );
}

#[test]
fn a_floor_one_above_the_window_is_not_answered() {
    assert_eq!(
        after_stale(10, Some(10 + RESIGN_WINDOW + 1)),
        Err(ResignRefusal::BeyondWindow)
    );
}

#[test]
fn a_floor_below_what_was_signed_is_answered_one_above_what_was_signed() {
    assert_eq!(after_stale(10, Some(3)), Ok(11));
}

#[test]
fn a_floor_equal_to_what_was_signed_is_answered_one_above_it() {
    assert_eq!(after_stale(10, Some(10)), Ok(11));
}

#[test]
fn an_answer_that_reports_no_floor_is_not_answered() {
    assert_eq!(after_stale(10, None), Err(ResignRefusal::NoCurrentReported));
}

#[test]
fn a_window_that_overflows_is_not_answered() {
    assert_eq!(
        after_stale(u64::MAX - 5, Some(u64::MAX)),
        Err(ResignRefusal::NoSuccessor)
    );
}

#[test]
fn the_largest_number_is_never_signed() {
    assert_eq!(successor(u64::MAX - 2), Some(u64::MAX - 1));
    assert_eq!(successor(u64::MAX - 1), None);
    assert_eq!(successor(u64::MAX), None);
    assert_eq!(
        after_stale(u64::MAX - 1, Some(u64::MAX - 1)),
        Err(ResignRefusal::NoSuccessor)
    );
}

#[test]
fn a_stale_bundle_gives_a_new_bundle_version_and_a_new_batch_sequence() {
    assert_eq!(
        decide(floor(5, 2), Stale::Bundle(Some(8))),
        Ok(Numbers {
            bundle_version: Some(9),
            batch_sequence: 3,
        }),
        "the bundle is max(own, reported) + 1 and the batch counter is its own"
    );
}

#[test]
fn a_stale_batch_gives_a_new_batch_sequence_and_keeps_the_bundle() {
    assert_eq!(
        decide(floor(5, 2), Stale::Batch(Some(1))),
        Ok(Numbers {
            bundle_version: None,
            batch_sequence: 3,
        }),
        "own + 1 when the floor is below"
    );
}

#[test]
fn a_stale_batch_is_judged_by_the_batch_counter_and_not_by_the_bundle_version() {
    assert_eq!(
        decide(floor(1, 5), Stale::Batch(Some(5 + RESIGN_WINDOW))),
        Ok(Numbers {
            bundle_version: None,
            batch_sequence: 5 + RESIGN_WINDOW + 1,
        })
    );
    assert_eq!(
        decide(floor(1, 5), Stale::Batch(Some(5 + RESIGN_WINDOW + 1))),
        Err(ResignRefusal::BeyondWindow),
        "a batch floor beyond the window has no other number to wait for"
    );
}

#[test]
fn each_refusal_comes_from_its_own_input() {
    let beyond = Stale::Bundle(Some(5 + RESIGN_WINDOW + 1));
    assert_eq!(
        decide(floor(5, 5), beyond),
        Err(ResignRefusal::BeyondWindow),
        "a floor beyond the window"
    );
    assert_eq!(
        decide(floor(5, 5), Stale::Bundle(None)),
        Err(ResignRefusal::NoCurrentReported),
        "no floor reported"
    );
    assert_eq!(
        decide(floor(5, 5), Stale::Batch(None)),
        Err(ResignRefusal::NoCurrentReported),
        "no floor reported for the batch"
    );
    assert_eq!(
        decide(floor(5, u64::MAX - 1), Stale::Bundle(Some(5))),
        Err(ResignRefusal::NoSuccessor),
        "a batch counter with no successor"
    );
}

#[test]
fn a_window_that_overflows_is_no_successor_and_never_beyond_the_window() {
    let edge = u64::MAX - 5;

    assert_eq!(
        decide(floor(edge, 1), Stale::Bundle(Some(u64::MAX))),
        Err(ResignRefusal::NoSuccessor)
    );
    assert_eq!(
        decide(floor(1, edge), Stale::Batch(Some(u64::MAX))),
        Err(ResignRefusal::NoSuccessor)
    );
}

#[test]
fn a_floor_beyond_the_window_with_a_batch_counter_that_has_no_successor_is_no_successor() {
    assert_eq!(
        bundle_numbers(floor(5, u64::MAX - 1), Some(5 + RESIGN_WINDOW + 1)),
        Err(ResignRefusal::NoSuccessor),
        "the window is not what refused: the other number has no successor"
    );
}

#[test]
fn a_missing_floor_is_named_before_a_batch_counter_with_no_successor() {
    assert_eq!(
        bundle_numbers(floor(5, u64::MAX - 1), None),
        Err(ResignRefusal::NoCurrentReported)
    );
}
