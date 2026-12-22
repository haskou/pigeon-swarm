// SPDX-License-Identifier: AGPL-3.0-only
//! The refusals of a username, told apart through `pigeon_sdk::handle` alone: the file names no
//! `pigeon-crypto`, `pigeon-core` or `pigeon-proto` path, as a front end that ADR 0004 keeps off
//! those crates must be able to. Every variant is matched without a wildcard, so a variant the
//! SDK adds makes this file stop compiling until the caller learns it.

use pigeon_sdk::{
    handle::{
        FullHandle, FullHandleError, HandleError, HandleNameError, HandlePublishOutcome,
        HandleRefusedStep, IndexKind, PublicationRefusal, PublicationState,
    },
    profile::username::UsernameError,
};

/// The word a front end shows for a name that breaks a rule of the format.
const fn name_rule(error: HandleNameError) -> &'static str {
    match error {
        HandleNameError::TooShort => "short",
        HandleNameError::TooLong => "long",
        HandleNameError::EmailShape => "email",
        HandleNameError::InvalidCharacter => "character",
        HandleNameError::MustStartWithLetter => "start",
        HandleNameError::EndsWithSeparator => "end",
        HandleNameError::ConsecutiveSeparators => "separators",
        HandleNameError::PhoneShape => "phone",
        HandleNameError::Reserved => "reserved",
    }
}

/// The time a rename is allowed, or none for the other refusal.
const fn rename_time(refusal: PublicationRefusal) -> Option<u64> {
    match refusal {
        PublicationRefusal::ReservedName => None,
        PublicationRefusal::RenameTooSoon { available_at } => Some(available_at),
    }
}

/// What the node answered, as a word and the version it names.
const fn answer(outcome: HandlePublishOutcome) -> (&'static str, Option<u64>) {
    match outcome {
        HandlePublishOutcome::Stored { version } => ("stored", Some(version)),
        HandlePublishOutcome::AlreadyHeld { version } => ("held", Some(version)),
        HandlePublishOutcome::Stale { current } => ("stale", Some(current)),
        HandlePublishOutcome::KeyFull => ("key full", None),
        HandlePublishOutcome::AccountCapReached => ("account cap", None),
        HandlePublishOutcome::ShareFull => ("share full", None),
        HandlePublishOutcome::IdentityLimitReached => ("identity limit", None),
        HandlePublishOutcome::Refused(step) => (refused_step(step), None),
    }
}

const fn refused_step(step: HandleRefusedStep) -> &'static str {
    match step {
        HandleRefusedStep::Encoding => "encoding",
        HandleRefusedStep::Name => "name",
        HandleRefusedStep::Network => "network",
        HandleRefusedStep::Time => "time",
        HandleRefusedStep::Keys => "keys",
        HandleRefusedStep::Account => "account",
        HandleRefusedStep::IndexKey => "index key",
        HandleRefusedStep::Signature => "signature",
        HandleRefusedStep::NotAdmitted => "not admitted",
    }
}

/// The word a front end shows for a typed full username that is not one.
const fn full_handle_rule(error: FullHandleError) -> &'static str {
    match error {
        FullHandleError::TooLong => "long",
        FullHandleError::MissingTag => "no suffix",
        FullHandleError::SeveralSeparators => "several #",
        FullHandleError::BadTag => "bad suffix",
        FullHandleError::Name(rule) => name_rule(rule),
    }
}

/// The index a node refused the record under.
const fn index_word(kind: IndexKind) -> &'static str {
    match kind {
        IndexKind::FullHandle => "full handle",
        IndexKind::Name => "name",
    }
}

const fn state_word(state: PublicationState) -> &'static str {
    match state {
        PublicationState::NotPublished => "withdrawn",
        PublicationState::FullHandleOnly => "full handle",
        PublicationState::FindableByName => "by name",
    }
}

#[test]
fn every_rule_a_typed_name_can_break_is_told_apart() {
    let words = [
        HandleNameError::TooShort,
        HandleNameError::TooLong,
        HandleNameError::EmailShape,
        HandleNameError::InvalidCharacter,
        HandleNameError::MustStartWithLetter,
        HandleNameError::EndsWithSeparator,
        HandleNameError::ConsecutiveSeparators,
        HandleNameError::PhoneShape,
        HandleNameError::Reserved,
    ]
    .map(name_rule);

    let mut distinct = words.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), words.len(), "no two rules share a word");
}

#[test]
fn a_rename_refusal_gives_the_time_it_is_allowed_and_a_reserved_name_gives_none() {
    let too_soon = PublicationRefusal::RenameTooSoon {
        available_at: 1_700_086_400,
    };
    let error = HandleError::Username(UsernameError::Refused(too_soon));

    let HandleError::Username(UsernameError::Refused(read)) = error else {
        panic!("the refusal comes inside the handle error");
    };

    assert_eq!(rename_time(read), Some(1_700_086_400));
    assert_eq!(rename_time(PublicationRefusal::ReservedName), None);
}

#[test]
fn every_answer_of_the_node_is_told_apart_and_a_refused_step_by_its_check() {
    let answers = [
        HandlePublishOutcome::Stored { version: 3 },
        HandlePublishOutcome::AlreadyHeld { version: 3 },
        HandlePublishOutcome::Stale { current: 9 },
        HandlePublishOutcome::KeyFull,
        HandlePublishOutcome::AccountCapReached,
        HandlePublishOutcome::ShareFull,
        HandlePublishOutcome::IdentityLimitReached,
    ]
    .map(answer);
    let steps = [
        HandleRefusedStep::Encoding,
        HandleRefusedStep::Name,
        HandleRefusedStep::Network,
        HandleRefusedStep::Time,
        HandleRefusedStep::Keys,
        HandleRefusedStep::Account,
        HandleRefusedStep::IndexKey,
        HandleRefusedStep::Signature,
        HandleRefusedStep::NotAdmitted,
    ]
    .map(|step| answer(HandlePublishOutcome::Refused(step)));

    assert_eq!(answers[0], ("stored", Some(3)));
    assert_eq!(answers[2], ("stale", Some(9)));
    let mut words: Vec<_> = answers
        .iter()
        .chain(&steps)
        .map(|(word, _)| *word)
        .collect();
    let count = words.len();
    words.sort_unstable();
    words.dedup();
    assert_eq!(words.len(), count, "no two answers share a word");
}

#[test]
fn the_states_and_the_full_handle_of_a_status_are_named_by_the_same_path() {
    let handle = FullHandle::parse("alice#0000-0000-0000-0000");

    assert_eq!(
        [
            PublicationState::NotPublished,
            PublicationState::FullHandleOnly,
            PublicationState::FindableByName,
        ]
        .map(state_word),
        ["withdrawn", "full handle", "by name"]
    );
    assert_eq!(handle.unwrap().to_string(), "alice#0000-0000-0000-0000");
}

/// The refusal of a typed name comes through the error of the SDK as the same type.
#[test]
fn a_typed_name_that_breaks_a_rule_comes_as_that_rule_through_the_handle_error() {
    let error = HandleError::from(HandleNameError::PhoneShape);

    let HandleError::UsernameName(rule) = error else {
        panic!("the rule comes as the name error");
    };

    assert_eq!(name_rule(rule), "phone");
}

#[test]
fn every_way_a_typed_full_username_is_refused_is_told_apart() {
    let words = [
        FullHandleError::TooLong,
        FullHandleError::MissingTag,
        FullHandleError::SeveralSeparators,
        FullHandleError::BadTag,
        FullHandleError::Name(HandleNameError::TooShort),
    ]
    .map(full_handle_rule);
    let error = HandleError::from(FullHandleError::Name(HandleNameError::Reserved));

    let HandleError::FullHandle(inner) = error else {
        panic!("the refusal comes as the full handle error");
    };

    assert_eq!(full_handle_rule(inner), "reserved");
    assert_eq!(
        words,
        ["long", "no suffix", "several #", "bad suffix", "short"]
    );
}

#[test]
fn the_index_of_a_key_is_told_apart() {
    assert_eq!(index_word(IndexKind::Name), "name");
    assert_eq!(index_word(IndexKind::FullHandle), "full handle");
}
