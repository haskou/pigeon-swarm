// SPDX-License-Identifier: AGPL-3.0-only
//! The rows of a alias: each way a text is no name, and each way the library
//! can refuse to store one. A store failure cannot be built outside the
//! library, so its row is proven by the arm that names it and the generic row
//! beside it.

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{HandleError, LocalNameError};

use super::{alias_fault, checked, clear_alias, name_fault, set_alias};
use crate::backend::chat::session::Shared;
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{AccountKey, AliasFault, LocalNameText, NameFault};
use crate::port::doubles::block_on;

fn text(text: &str) -> LocalNameText {
    LocalNameText::new(text.to_owned())
}

#[test]
fn a_text_the_library_refuses_is_refused_with_its_own_reason() {
    assert_eq!(name_fault(LocalNameError::Empty), NameFault::Empty);
    assert_eq!(name_fault(LocalNameError::TooLong), NameFault::TooLong);
    assert_eq!(
        name_fault(LocalNameError::ControlCharacter),
        NameFault::ControlCharacter
    );
}

#[test]
fn the_rules_of_the_library_decide_the_text_before_any_call() {
    assert_eq!(checked(&text("")).err(), Some(NameFault::Empty));
    assert_eq!(
        checked(&text(&"a".repeat(129))).err(),
        Some(NameFault::TooLong)
    );
    assert_eq!(
        checked(&text("Mum\u{7}")).err(),
        Some(NameFault::ControlCharacter)
    );
    let longest = "a".repeat(128);
    assert_eq!(
        checked(&text(&longest))
            .ok()
            .map(|name| name.as_str().len()),
        Some(128)
    );
}

#[test]
fn a_text_that_draws_nothing_is_empty() {
    assert_eq!(checked(&text("\u{200b}")).err(), Some(NameFault::Empty));
    assert!(checked(&text("Mum")).is_ok());
    assert!(checked(&text("\u{200b}M")).is_ok());
}

#[test]
fn a_text_that_is_no_name_is_no_alias_for_the_same_reason() {
    for (fault, alias) in [
        (NameFault::Empty, AliasFault::Empty),
        (NameFault::TooLong, AliasFault::TooLong),
        (NameFault::ControlCharacter, AliasFault::ControlCharacter),
        (NameFault::Unclassified, AliasFault::Unclassified),
    ] {
        assert_eq!(AliasFault::from(fault), alias);
    }
}

#[test]
fn a_closed_account_is_closed() {
    for error in [HandleError::Closed, HandleError::ActorPanicked] {
        assert_eq!(alias_fault(&error), AliasFault::Closed);
    }
}

#[test]
fn a_contact_the_library_does_not_hold_is_not_a_contact() {
    assert_eq!(
        alias_fault(&HandleError::Sdk(SdkError::UnknownContact)),
        AliasFault::NotAContact
    );
}

#[test]
fn any_other_error_is_unclassified() {
    assert_eq!(
        alias_fault(&HandleError::Sdk(SdkError::NothingReceived)),
        AliasFault::Unclassified
    );
    assert_eq!(
        alias_fault(&HandleError::HistoryDamaged),
        AliasFault::Unclassified
    );
}

#[test]
fn a_runtime_with_no_account_changes_no_name() {
    let (events, _read) = tokio::sync::mpsc::unbounded_channel();
    let library = LibrarySettings::defaults().expect("the defaults are taken");
    let shared = Shared::new(events, library);
    let key = AccountKey::new([1; 32]);
    assert_eq!(block_on(clear_alias(&shared, key)), Err(AliasFault::Closed));
    assert_eq!(
        block_on(set_alias(&shared, key, &text("Mum"))),
        Err(AliasFault::Closed)
    );
}
