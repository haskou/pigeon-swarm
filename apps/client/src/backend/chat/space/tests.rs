// SPDX-License-Identifier: AGPL-3.0-only
//! The faults of the calls about the room the history takes: one test per
//! row. A store failure cannot be built outside the library, so its row is
//! proven by the arm that names it and the generic row beside it.

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{HandleError, MAX_RETENTION_ROWS, MIN_RETENTION_ROWS};

use super::{clear_fault, history_space, keep_fault, setting_of, space_fault};
use crate::backend::chat::account::recording::{Recording, account, own};
use crate::backend::chat::session::{ChatSession, Shared};
use crate::backend::settings::LibrarySettings;
use crate::port::space::{
    ClearFault, Fullness, KEEP_MAX, KEEP_MIN, KeepFault, KeepNewest, Space, SpaceFault,
};

/// What the port says of the space of an account that is open and holds no
/// contact, when its store answers `answer` for the account itself.
fn space_with_no_contact(answer: Result<Fullness, HandleError>) -> Result<Space, SpaceFault> {
    let double = Recording::default();
    double.history_takes(account(9), answer);
    let library = LibrarySettings::defaults().expect("the defaults are taken");
    let (events, _kept) = tokio::sync::mpsc::unbounded_channel();
    let shared = Shared::<Recording>::new(events, library);
    let session = ChatSession::new(double, None, own(9));
    assert_eq!(session.accounts.listed(), []);
    shared.borrow_mut().session = Some(session);
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime for the test")
        .block_on(history_space(&shared))
}

#[test]
fn a_stored_history_is_measured_when_the_session_holds_no_contact() {
    let fullness = Fullness::of(97, 100);
    assert_eq!(
        space_with_no_contact(Ok(fullness)),
        Ok(Space {
            fullness,
            keep: None
        })
    );
}

#[test]
fn a_history_that_was_not_read_is_a_fault_when_the_session_holds_no_contact() {
    assert_eq!(
        space_with_no_contact(Err(HandleError::HistoryDamaged)),
        Err(SpaceFault::Damaged)
    );
    assert_eq!(
        space_with_no_contact(Err(HandleError::Closed)),
        Err(SpaceFault::Closed)
    );
}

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
