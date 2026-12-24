// SPDX-License-Identifier: AGPL-3.0-only
//! What each answer of the account library about a username becomes, and how
//! far the node confirmed it.

use pigeon_crypto::error::CryptoError;
use pigeon_crypto::handle::name::HandleName;
use pigeon_sdk::handle::PublicationState;

use super::*;

/// The time of the tests, in Unix seconds.
const NOW: u64 = 1_800_000_000;

#[test]
fn every_refusal_of_the_name_has_its_fault() {
    for (refused, fault) in [
        (HandleNameError::TooShort, UsernameFault::TooShort),
        (HandleNameError::TooLong, UsernameFault::TooLong),
        (HandleNameError::EmailShape, UsernameFault::Email),
        (HandleNameError::InvalidCharacter, UsernameFault::Character),
        (
            HandleNameError::MustStartWithLetter,
            UsernameFault::FirstLetter,
        ),
        (
            HandleNameError::EndsWithSeparator,
            UsernameFault::EndsWithSeparator,
        ),
        (
            HandleNameError::ConsecutiveSeparators,
            UsernameFault::TwoSeparators,
        ),
        (HandleNameError::PhoneShape, UsernameFault::Phone),
        (HandleNameError::Reserved, UsernameFault::Reserved),
    ] {
        assert_eq!(
            username_fault(&HandleError::UsernameName(refused), NOW),
            fault
        );
    }
}

#[test]
fn every_refusal_of_the_node_has_its_fault_and_a_record_it_holds_has_none() {
    for (outcome, fault) in [
        (HandlePublishOutcome::Stored { version: 1 }, None),
        (HandlePublishOutcome::AlreadyHeld { version: 1 }, None),
        (
            HandlePublishOutcome::Stale { current: 2 },
            Some(NodeFault::NewerHeld),
        ),
        (
            HandlePublishOutcome::AccountCapReached,
            Some(NodeFault::AccountCap),
        ),
        (
            HandlePublishOutcome::IdentityLimitReached,
            Some(NodeFault::NodeLimit),
        ),
        (
            HandlePublishOutcome::ShareFull,
            Some(NodeFault::NetworkFull),
        ),
        (HandlePublishOutcome::KeyFull, Some(NodeFault::KeyFull)),
    ] {
        assert_eq!(node_fault(outcome), fault, "{outcome:?}");
    }
}

#[test]
fn each_check_that_refused_has_its_cause_and_only_the_time_speaks_of_the_clock() {
    for (step, fault) in [
        (HandleRefusedStep::Time, NodeFault::TimeRefused),
        (HandleRefusedStep::NotAdmitted, NodeFault::NotAdmitted),
        (HandleRefusedStep::Name, NodeFault::NameKept),
        (HandleRefusedStep::Encoding, NodeFault::NotAccepted),
        (HandleRefusedStep::Network, NodeFault::NotAccepted),
        (HandleRefusedStep::Keys, NodeFault::NotAccepted),
        (HandleRefusedStep::Account, NodeFault::NotAccepted),
        (HandleRefusedStep::IndexKey, NodeFault::NotAccepted),
        (HandleRefusedStep::Signature, NodeFault::NotAccepted),
    ] {
        let outcome = HandlePublishOutcome::Refused(step);
        assert_eq!(node_fault(outcome), Some(fault), "{step:?}");
    }
}

#[test]
fn two_answers_give_the_first_in_the_order_whatever_their_place() {
    let stale = HandlePublishOutcome::Stale { current: 2 };
    let full = HandlePublishOutcome::KeyFull;
    let first = UsernameFault::Node(NodeFault::NewerHeld);
    let of_a_name = |outcomes: Vec<_>| first_fault(outcomes, UsernameFault::Node);
    let of_a_rename = |outcomes: Vec<_>| first_fault(outcomes, UsernameFault::RenameStopped);
    assert_eq!(of_a_name(vec![stale, full]), first);
    assert_eq!(of_a_name(vec![full, stale]), first);
    let held = HandlePublishOutcome::Stored { version: 1 };
    assert_eq!(
        of_a_name(vec![held, full]),
        UsernameFault::Node(NodeFault::KeyFull)
    );
    // A rename that stopped keeps the reason of the node.
    assert_eq!(
        of_a_rename(vec![held, HandlePublishOutcome::AccountCapReached]),
        UsernameFault::RenameStopped(NodeFault::AccountCap)
    );
    assert_eq!(of_a_name(vec![held]), UsernameFault::Unclassified);
    assert_eq!(of_a_rename(vec![held]), UsernameFault::Unclassified);
}

#[test]
fn a_change_that_comes_too_soon_says_the_hours_to_wait_rounded_up() {
    let too_soon = |available_at| {
        username_fault(
            &HandleError::Username(UsernameError::Refused(PublicationRefusal::RenameTooSoon {
                available_at,
            })),
            NOW,
        )
    };
    for (seconds, hours) in [
        (1, 1),
        (HOUR_S, 1),
        (HOUR_S + 1, 2),
        (23 * HOUR_S + 60, 24),
        (24 * HOUR_S, 24),
    ] {
        assert_eq!(
            too_soon(NOW + seconds),
            UsernameFault::TooSoon { hours },
            "{seconds}"
        );
    }
    // The wait ended between the answer and this reading of the clock.
    assert_eq!(too_soon(NOW - 1), UsernameFault::TooSoon { hours: 1 });
}

#[test]
fn the_other_refusals_have_their_fault() {
    for (error, fault) in [
        (HandleError::Closed, UsernameFault::Closed),
        (HandleError::NoUsername, UsernameFault::NoUsername),
        (
            HandleError::Sdk(SdkError::OwnDeviceRemoved),
            UsernameFault::DeviceRemoved,
        ),
        (
            HandleError::Username(UsernameError::Refused(PublicationRefusal::ReservedName)),
            UsernameFault::Reserved,
        ),
        (
            HandleError::Username(UsernameError::VersionExhausted),
            UsernameFault::Unclassified,
        ),
    ] {
        assert_eq!(username_fault(&error, NOW), fault, "{error:?}");
        assert_eq!(change_fault(&error, NOW), fault, "{error:?}");
    }
}

#[test]
fn only_a_change_that_was_not_taken_is_told_as_busy() {
    let busy = HandleError::Busy;
    assert_eq!(change_fault(&busy, NOW), UsernameFault::Busy);
    // A read that was busy says nothing of the change before it.
    assert_eq!(username_fault(&busy, NOW), UsernameFault::Unclassified);
}

#[test]
fn a_store_that_failed_and_a_node_that_did_not_answer_have_their_fault() {
    let store = CryptoError::InvalidDeviceId.into();
    let gone = || TransportError::TimedOut;
    let odd = || TransportError::UnexpectedResponse;
    for (error, fault) in [
        (
            HandleError::Username(UsernameError::Store(store)),
            UsernameFault::Store,
        ),
        (
            HandleError::Sdk(SdkError::from(store)),
            UsernameFault::Store,
        ),
        (
            HandleError::Username(UsernameError::Transport(gone())),
            UsernameFault::Unreachable,
        ),
        (
            HandleError::Sdk(SdkError::Transport(gone())),
            UsernameFault::Unreachable,
        ),
        (
            HandleError::Username(UsernameError::Transport(odd())),
            UsernameFault::Unclassified,
        ),
    ] {
        assert_eq!(username_fault(&error, NOW), fault, "{error:?}");
        assert_eq!(change_fault(&error, NOW), fault, "{error:?}");
    }
}

#[test]
fn a_refusal_that_names_no_key_is_not_understood() {
    // Only the library makes the answer for one key, so the two errors reach
    // their arm here with none; the reasons are in the tests of `first_fault`.
    let held = PublicationState::NotPublished.keys();
    for (error, named) in [
        (
            UsernameError::NodeRefused {
                name: HandleName::normalize("alice").unwrap(),
                held,
                refused: Vec::new(),
            },
            Some("alice"),
        ),
        (
            UsernameError::RenameIncomplete {
                held,
                refused: Vec::new(),
            },
            None,
        ),
    ] {
        let error = HandleError::Username(error);
        assert_eq!(username_fault(&error, NOW), UsernameFault::Unclassified);
        // The name of the refused step goes along, and into no debug text.
        let refused = change_refused(&error, NOW);
        assert_eq!(refused.name.as_ref().map(TypedName::text), named);
        assert!(!format!("{refused:?}").contains("alice"), "{refused:?}");
    }
}

#[test]
fn a_username_is_confirmed_only_when_nothing_waits_is_due_or_is_lost() {
    let later = Some(NOW + 1);
    let kept = LastRenewal::KeysKept;
    let lost = LastRenewal::KeyLost;
    for (due_at, pending, last, shown) in [
        (later, false, kept, Standing::Confirmed),
        (None, false, kept, Standing::Confirmed),
        (later, true, kept, Standing::Waiting),
        (later, true, lost, Standing::Waiting),
        (later, false, lost, Standing::RenewalRefused),
        (Some(NOW), false, kept, Standing::Renewing),
        (Some(NOW), true, lost, Standing::Renewing),
    ] {
        assert_eq!(
            standing(due_at, NOW, pending, last),
            shown,
            "{due_at:?} {pending} {last:?}"
        );
    }
}

#[test]
fn another_username_is_allowed_from_the_time_the_library_gives() {
    assert!(allowed(None, NOW));
    assert!(allowed(Some(NOW), NOW));
    assert!(!allowed(Some(NOW + 1), NOW));
}

#[test]
fn the_choice_of_the_person_reaches_the_library_and_comes_back() {
    for choice in [
        Findable::NotPublished,
        Findable::FullUsernameOnly,
        Findable::ByName,
    ] {
        assert_eq!(findable(Some(publication_state(choice))), choice);
    }
}

#[test]
fn a_kept_step_is_a_renewal_only_when_the_library_says_so() {
    assert_eq!(kept_step(false, false), None);
    assert_eq!(kept_step(true, true), Some(KeptStep::Renewal));
    assert_eq!(kept_step(true, false), Some(KeptStep::Change));
}
