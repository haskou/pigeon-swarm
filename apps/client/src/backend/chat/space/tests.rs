// SPDX-License-Identifier: AGPL-3.0-only
//! The faults of the calls about the room the history takes: one test per
//! row. A store failure cannot be built outside the library, so its row is
//! proven by the arm that names it and the generic row beside it.

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{HandleError, MAX_RETENTION_ROWS, MIN_RETENTION_ROWS};

use super::{clear_fault, keep_fault, setting_of, space_fault};
use crate::port::space::{ClearFault, KEEP_MAX, KEEP_MIN, KeepFault, KeepNewest, SpaceFault};

#[test]
fn a_closed_account_is_closed_for_each_of_the_three_calls() {
    for error in [HandleError::Closed, HandleError::ActorPanicked] {
        assert_eq!(clear_fault(&error), ClearFault::Closed);
        assert_eq!(space_fault(&error), SpaceFault::Closed);
        assert_eq!(keep_fault(&error), KeepFault::Closed);
    }
}

#[test]
fn a_damaged_history_is_named_for_the_deletion_and_the_read_and_not_for_the_setting() {
    assert_eq!(
        clear_fault(&HandleError::HistoryDamaged),
        ClearFault::Damaged
    );
    assert_eq!(
        space_fault(&HandleError::HistoryDamaged),
        SpaceFault::Damaged
    );
    assert_eq!(
        keep_fault(&HandleError::HistoryDamaged),
        KeepFault::Unclassified
    );
}

#[test]
fn any_other_error_is_the_generic_fault_of_its_call() {
    let other = HandleError::Sdk(SdkError::NothingReceived);
    assert_eq!(clear_fault(&other), ClearFault::Unclassified);
    assert_eq!(space_fault(&other), SpaceFault::Unclassified);
    assert_eq!(keep_fault(&other), KeepFault::Unclassified);
}

#[test]
fn the_bounds_of_the_port_are_the_bounds_of_the_library() {
    assert_eq!(
        (KEEP_MIN, KEEP_MAX),
        (MIN_RETENTION_ROWS, MAX_RETENTION_ROWS)
    );
}

#[test]
fn a_count_of_the_port_is_a_setting_of_the_library_with_the_same_rows() {
    for rows in [KEEP_MIN, 1_000, KEEP_MAX] {
        let keep = KeepNewest::new(rows).unwrap_or_else(|_| panic!("{rows} is in range"));
        assert_eq!(
            setting_of(keep).map(pigeon_sdk::RetentionSetting::rows),
            Some(rows)
        );
    }
}
