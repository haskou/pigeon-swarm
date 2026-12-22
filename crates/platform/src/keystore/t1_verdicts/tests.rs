// SPDX-License-Identifier: AGPL-3.0-only
//! The verdicts of the store mark, the mark window and the witness of a name.
//!
//! Each half of every compound rule has a row that fails through that half alone: the witness
//! half (mark here, no witness), the mark half (witness here, no mark) and, for a removal, the
//! boot half (this boot, both here).

use super::*;

const KEY_MISSING: FactorSourceError = FactorSourceError::KeyLost(KeyLossReason::KeyMissing);
const ANOTHER_STORE: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::AnotherStore);

/// A mark reply of counts only: enough for the verdict, whose compare is the reply's own.
#[derive(Debug, PartialEq)]
struct Counts(usize, usize);

impl MarkRead for Counts {
    fn presence(&self) -> Result<bool, FactorSourceError> {
        presence_of_a_mark(self.0, self.1)
    }
}

/// A failure that is key loss or not.
struct Failure(bool);

impl WindowFailure for Failure {
    fn is_key_loss(&self) -> bool {
        self.0
    }
}

/// The marks to read are the first ones listed, by the counts of the unlocked and the locked list.
#[test]
fn marks_to_read_gives_at_most_three_and_refuses_only_locked_marks() {
    let listed = ["d", "a", "c", "b"];
    let rows = [
        (0, 0, Ok(0)),
        (0, 1, Err(STORE_LOCKED)),
        (1, 1, Ok(1)),
        (2, 2, Ok(2)),
        (3, 0, Ok(3)),
        (4, 0, Ok(3)),
    ];
    for (unlocked, locked, read) in rows {
        assert_eq!(
            marks_to_read(&listed[..unlocked], locked),
            read.map(|count| &listed[..count]),
            "{unlocked} unlocked, {locked} locked"
        );
    }
}

#[test]
fn a_create_needs_the_mark_of_its_name_here() {
    assert_eq!(mark_required(true), Ok(()));
    assert_eq!(mark_required(false), Err(UNCLASSIFIED));
}

#[test]
fn a_mark_is_here_only_when_the_exact_search_finds_it_unlocked() {
    assert_eq!(presence_of_a_mark(0, 0), Ok(false));
    assert_eq!(presence_of_a_mark(0, 1), Err(STORE_LOCKED));
    assert_eq!(presence_of_a_mark(1, 0), Ok(true));
    assert_eq!(presence_of_a_mark(2, 1), Ok(true));
}

#[test]
fn a_proven_absence_counts_only_beside_the_witness_in_the_store_of_its_mark() {
    let rows = [
        (true, true, true),
        (true, false, false),
        (false, true, false),
        (false, false, false),
    ];
    for (prepared_here, witness_here, counts) in rows {
        assert_eq!(
            a_proven_absence_counts(prepared_here, witness_here),
            counts,
            "mark here {prepared_here}, witness here {witness_here}"
        );
    }
}

/// A read of a proven absence is key loss only where the absence counts; every other row is
/// temporary, never a restore: a store without the mark of the name is another store whatever
/// the witness, and a store with the mark and without the witness stays unclassified (row R-A).
#[test]
fn a_read_of_a_proven_absence_is_key_loss_only_beside_the_witness() {
    let rows = [
        (true, true, KEY_MISSING),
        (true, false, UNCLASSIFIED),
        (false, true, ANOTHER_STORE),
        (false, false, ANOTHER_STORE),
    ];
    for (prepared_here, witness_here, answer) in rows {
        assert_eq!(
            read_answer_on_proven_absence(prepared_here, witness_here),
            answer,
            "mark here {prepared_here}, witness here {witness_here}"
        );
    }
}

/// All eight rows; the three rows with exactly one conjunct false each fail through that
/// conjunct alone.
#[test]
fn a_removal_of_a_proven_absence_is_final_only_for_another_boot_beside_the_witness() {
    let rows = [
        (false, true, true, Removal::AbsentFinal),
        (true, true, true, Removal::AbsentPending),
        (false, false, true, Removal::AbsentPending),
        (false, true, false, Removal::AbsentPending),
        (true, false, true, Removal::AbsentPending),
        (true, true, false, Removal::AbsentPending),
        (false, false, false, Removal::AbsentPending),
        (true, false, false, Removal::AbsentPending),
    ];
    for (from_this_boot, prepared_here, witness_here, removal) in rows {
        assert_eq!(
            removal_on_proven_absence(from_this_boot, prepared_here, witness_here),
            removal,
            "this boot {from_this_boot}, mark here {prepared_here}, witness here {witness_here}"
        );
    }
}

/// A locked-only mark at either end is store locked before the compare; equal replies pass and
/// any other difference is unclassified.
#[test]
fn the_window_verdict_checks_the_lock_first_then_the_compare() {
    assert_eq!(verdict_of_the_window(&Counts(1, 0), &Counts(1, 0)), Ok(()));
    assert_eq!(verdict_of_the_window(&Counts(0, 0), &Counts(0, 0)), Ok(()));
    assert_eq!(
        verdict_of_the_window(&Counts(1, 0), &Counts(0, 0)),
        Err(UNCLASSIFIED)
    );
    assert_eq!(
        verdict_of_the_window(&Counts(0, 1), &Counts(1, 0)),
        Err(STORE_LOCKED)
    );
    assert_eq!(
        verdict_of_the_window(&Counts(1, 0), &Counts(0, 1)),
        Err(STORE_LOCKED)
    );
}

#[test]
fn only_an_answer_that_retires_or_returns_takes_the_closing_read() {
    assert!(takes_the_closing_read(&Ok::<(), Failure>(())));
    assert!(takes_the_closing_read(&Err::<(), Failure>(Failure(true))));
    assert!(!takes_the_closing_read(&Err::<(), Failure>(Failure(false))));
}
