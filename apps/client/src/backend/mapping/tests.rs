// SPDX-License-Identifier: AGPL-3.0-only
//! Each value of the account library gives its typed state.
//!
//! The values are those a client can build: unit variants, the errors of the
//! transport, and errors the library returns from a real call that needs no
//! profile. Three rows have no test here because no client can build their
//! value: the key store that lost its key, the username that breaks a rule of
//! its form, and the display name the library refuses.

use std::io;

use pigeon_platform::target_gate::TargetRefused;
use pigeon_sdk::{
    HandleError, LinkingCodeError, ProfileError,
    error::{SdkError, TransportError},
    handle::PublicationState,
    profile::{
        FirstRunChoice, KeyStoreClass, ProtectionLevel, SetUpRefusal, username::UsernameError,
    },
};

use super::{
    OpenKind, classify, confirm_fault, create_fault, first_run_choice, names_fault, node_refusal,
    profile_start, protect_refusal, publication_state, publish_fault, reveal_fault, session_fault,
    tier, unlock_fault,
};
use crate::port::first_run::{
    CreateFault, Findability, LowerTierChoice, NamesFault, NodeRefusal, ProfileStart,
    ProtectRefusal, PublishFault, SeedFault, SessionFault, Tier, UnlockFault,
};

/// A cause for a transport error.
fn cause() -> io::Error {
    io::Error::other("made by a test")
}

/// A profile error of the class "the key store cannot answer now".
fn store_cannot_answer() -> ProfileError {
    ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListFull)
}

/// The error of a second display of one seed, from the library itself.
fn already_displayed() -> SdkError {
    let mut pending = pigeon_sdk::begin_identity().expect("a seed can be made");
    pending
        .expose_for_display(|_| ())
        .expect("the first display works");
    pending
        .expose_for_display(|_| ())
        .expect_err("a second display is refused")
}

/// The error of a check before the display, from the library itself.
fn confirmed_before_display() -> SdkError {
    let pending = pigeon_sdk::begin_identity().expect("a seed can be made");
    let Err(error) = pending.confirm("0000") else {
        panic!("a check before the display is refused");
    };
    error
}

#[test]
fn the_choice_of_the_person_is_the_choice_of_the_library() {
    assert_eq!(
        first_run_choice(LowerTierChoice::FollowSelection),
        FirstRunChoice::FollowSelection
    );
    assert_eq!(
        first_run_choice(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer),
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer
    );
}

#[test]
fn each_findability_is_one_publication_state() {
    assert_eq!(
        publication_state(Findability::NotPublished),
        PublicationState::NotPublished
    );
    assert_eq!(
        publication_state(Findability::FullUsernameOnly),
        PublicationState::FullHandleOnly
    );
    assert_eq!(
        publication_state(Findability::ByName),
        PublicationState::FindableByName
    );
}

#[test]
fn a_folder_without_a_profile_is_fresh() {
    assert_eq!(profile_start(&Ok(false)), ProfileStart::Fresh);
}

#[test]
fn a_folder_with_a_profile_is_taken() {
    assert_eq!(
        profile_start(&Ok(true)),
        ProfileStart::ProfileExists { tier: None }
    );
}

#[test]
fn a_refused_target_at_the_start_is_its_own_state() {
    assert_eq!(
        profile_start(&Err(ProfileError::TargetRefused(TargetRefused))),
        ProfileStart::TargetRefused
    );
}

#[test]
fn any_other_error_at_the_start_is_the_generic_state() {
    assert_eq!(
        profile_start(&Err(ProfileError::RecordMissing)),
        ProfileStart::Unclassified
    );
    assert_eq!(
        profile_start(&Err(ProfileError::AlreadyOpen)),
        ProfileStart::Unclassified
    );
}

#[test]
fn a_node_address_has_one_refusal() {
    assert_eq!(
        node_refusal(LinkingCodeError::InvalidNodeAddress),
        NodeRefusal::Malformed
    );
}

#[test]
fn an_existing_profile_refuses_the_password_step() {
    assert_eq!(
        protect_refusal(&ProfileError::AlreadyExists),
        ProtectRefusal::ProfileExists
    );
    assert_eq!(
        protect_refusal(&ProfileError::AccountMismatch),
        ProtectRefusal::ProfileExists
    );
}

#[test]
fn a_profile_open_elsewhere_refuses_the_password_step() {
    assert_eq!(
        protect_refusal(&ProfileError::AlreadyOpen),
        ProtectRefusal::ProfileOpenElsewhere
    );
}

#[test]
fn a_refused_target_refuses_the_password_step() {
    assert_eq!(
        protect_refusal(&ProfileError::TargetRefused(TargetRefused)),
        ProtectRefusal::TargetRefused
    );
}

#[test]
fn a_password_that_is_not_text_is_a_refused_password() {
    assert_eq!(
        protect_refusal(&ProfileError::PasswordEncoding),
        ProtectRefusal::PasswordRefused
    );
}

#[test]
fn a_key_store_that_cannot_answer_is_temporary_at_the_password_step() {
    assert_eq!(
        protect_refusal(&store_cannot_answer()),
        ProtectRefusal::KeyStoreTemporary
    );
}

#[test]
fn any_other_error_at_the_password_step_is_the_generic_state() {
    assert_eq!(
        protect_refusal(&ProfileError::IncompleteCreation),
        ProtectRefusal::Unclassified
    );
    assert_eq!(
        protect_refusal(&ProfileError::RecordMissing),
        ProtectRefusal::Unclassified
    );
}

#[test]
fn an_existing_profile_stops_the_creation() {
    assert_eq!(
        create_fault(&ProfileError::AlreadyExists),
        CreateFault::ProfileExists
    );
    assert_eq!(
        create_fault(&ProfileError::AccountMismatch),
        CreateFault::ProfileExists
    );
}

#[test]
fn a_profile_open_elsewhere_stops_the_creation() {
    assert_eq!(
        create_fault(&ProfileError::AlreadyOpen),
        CreateFault::ProfileOpenElsewhere
    );
}

#[test]
fn a_refused_target_stops_the_creation() {
    assert_eq!(
        create_fault(&ProfileError::TargetRefused(TargetRefused)),
        CreateFault::TargetRefused
    );
}

#[test]
fn an_unfinished_creation_is_its_own_state() {
    assert_eq!(
        create_fault(&ProfileError::IncompleteCreation),
        CreateFault::IncompleteCreation
    );
}

#[test]
fn a_key_store_that_cannot_answer_is_temporary_at_the_creation() {
    assert_eq!(
        create_fault(&store_cannot_answer()),
        CreateFault::KeyStoreTemporary
    );
}

#[test]
fn a_password_error_at_the_creation_is_the_generic_state() {
    // The password passed its check at the protect step: the creation has no
    // state of its own for it.
    assert_eq!(
        create_fault(&ProfileError::PasswordEncoding),
        CreateFault::Unclassified
    );
    assert_eq!(
        create_fault(&ProfileError::RecordMissing),
        CreateFault::Unclassified
    );
}

#[test]
fn each_protection_level_of_the_library_is_one_tier() {
    assert_eq!(tier(ProtectionLevel::SystemLogin), Tier::SystemLogin);
    assert_eq!(tier(ProtectionLevel::PasswordOnly), Tier::PasswordOnly);
}

#[test]
fn a_hardware_level_has_no_name_in_this_client_and_is_not_guessed() {
    assert_eq!(tier(ProtectionLevel::Hardware), Tier::Unrecognised);
}

#[test]
fn a_second_display_is_already_shown() {
    assert_eq!(reveal_fault(&already_displayed()), SeedFault::AlreadyShown);
    assert_eq!(confirm_fault(&already_displayed()), SeedFault::AlreadyShown);
}

#[test]
fn a_check_before_the_display_is_not_shown() {
    assert_eq!(
        confirm_fault(&confirmed_before_display()),
        SeedFault::NotShown
    );
    assert_eq!(
        reveal_fault(&confirmed_before_display()),
        SeedFault::NotShown
    );
}

#[test]
fn any_other_error_of_the_reveal_is_no_seed_made() {
    assert_eq!(
        reveal_fault(&SdkError::NoNodeAddress),
        SeedFault::CouldNotMake
    );
}

#[test]
fn any_other_error_of_the_check_is_no_seed() {
    assert_eq!(confirm_fault(&SdkError::NoNodeAddress), SeedFault::NoSeed);
}

#[test]
fn an_address_the_transport_refuses_is_its_own_publish_state() {
    assert_eq!(
        publish_fault(&SdkError::Transport(TransportError::InvalidAddress)),
        PublishFault::AddressRefused
    );
}

#[test]
fn a_node_that_does_not_answer_is_unreachable() {
    for transport in [
        TransportError::build(cause()),
        TransportError::connect(cause()),
        TransportError::request(cause()),
        TransportError::TimedOut,
    ] {
        assert_eq!(
            publish_fault(&SdkError::Transport(transport)),
            PublishFault::Unreachable
        );
    }
}

#[test]
fn a_node_that_answers_and_refuses_is_refused() {
    for transport in [
        TransportError::UnexpectedResponse,
        TransportError::TimestampRefused { node_time_ms: 0 },
    ] {
        assert_eq!(
            publish_fault(&SdkError::Transport(transport)),
            PublishFault::Refused
        );
    }
}

#[test]
fn records_that_are_not_served_back_are_refused() {
    assert_eq!(
        publish_fault(&SdkError::NotServedBack),
        PublishFault::Refused
    );
}

#[test]
fn any_other_error_of_the_publication_is_the_generic_state() {
    assert_eq!(
        publish_fault(&SdkError::NoNodeAddress),
        PublishFault::Unclassified
    );
    assert_eq!(
        publish_fault(&SdkError::OwnDeviceRemoved),
        PublishFault::Unclassified
    );
}

#[test]
fn an_open_the_key_store_stops_is_temporary() {
    assert_eq!(
        session_fault(&HandleError::OpenFailed(store_cannot_answer())),
        SessionFault::KeyStoreTemporary
    );
}

#[test]
fn any_other_error_of_the_open_is_the_generic_state() {
    assert_eq!(
        session_fault(&HandleError::OpenFailed(ProfileError::AlreadyOpen)),
        SessionFault::Unclassified
    );
    assert_eq!(
        session_fault(&HandleError::ActorPanicked),
        SessionFault::Unclassified
    );
    assert_eq!(
        session_fault(&HandleError::Spawn(cause())),
        SessionFault::Unclassified
    );
}

#[test]
fn a_username_the_library_does_not_publish_is_not_published() {
    assert_eq!(
        names_fault(&HandleError::Username(UsernameError::VersionExhausted)),
        NamesFault::UsernameNotPublished
    );
    assert_eq!(
        names_fault(&HandleError::Username(UsernameError::Transport(
            TransportError::TimedOut
        ))),
        NamesFault::UsernameNotPublished
    );
}

#[test]
fn a_node_that_does_not_answer_the_names_is_unreachable() {
    assert_eq!(
        names_fault(&HandleError::Sdk(SdkError::Transport(
            TransportError::TimedOut
        ))),
        NamesFault::Unreachable
    );
    assert_eq!(
        names_fault(&HandleError::Sdk(SdkError::Transport(
            TransportError::connect(cause())
        ))),
        NamesFault::Unreachable
    );
}

#[test]
fn a_node_that_refuses_the_names_is_refused() {
    assert_eq!(
        names_fault(&HandleError::Sdk(SdkError::Transport(
            TransportError::UnexpectedResponse
        ))),
        NamesFault::Refused
    );
}

#[test]
fn any_other_error_of_the_names_is_the_generic_state() {
    assert_eq!(names_fault(&HandleError::Closed), NamesFault::Unclassified);
    assert_eq!(names_fault(&HandleError::Busy), NamesFault::Unclassified);
    assert_eq!(
        names_fault(&HandleError::Sdk(SdkError::NoNodeAddress)),
        NamesFault::Unclassified
    );
    assert_eq!(
        names_fault(&HandleError::Sdk(SdkError::Transport(
            TransportError::InvalidAddress
        ))),
        NamesFault::Unclassified
    );
}

/// Every kind of a failed open.
const OPEN_KINDS: [OpenKind; 5] = [
    OpenKind::AlreadyOpen,
    OpenKind::TargetRefused,
    OpenKind::IncompleteCreation,
    OpenKind::Other,
    OpenKind::NotOpenFailed,
];

#[test]
fn a_lost_key_is_a_lost_key_whatever_the_kind_of_the_failure() {
    for kind in OPEN_KINDS {
        assert_eq!(
            classify(Some(KeyStoreClass::KeyLost), kind),
            UnlockFault::KeyLost,
            "{kind:?}"
        );
    }
}

#[test]
fn a_key_store_that_cannot_answer_is_unclassified_and_never_a_lost_key() {
    // The library folds an unexpected answer of the store into this class:
    // it is not shown as "try again" until the two are told apart.
    for kind in OPEN_KINDS {
        assert_eq!(
            classify(Some(KeyStoreClass::Temporary), kind),
            UnlockFault::Unclassified,
            "{kind:?}"
        );
    }
}

#[test]
fn each_kind_with_no_key_store_class_gives_its_unlock_fault() {
    let table = [
        (OpenKind::AlreadyOpen, UnlockFault::OpenElsewhere),
        (OpenKind::TargetRefused, UnlockFault::TargetRefused),
        (
            OpenKind::IncompleteCreation,
            UnlockFault::IncompleteCreation,
        ),
        (OpenKind::Other, UnlockFault::Unclassified),
        (OpenKind::NotOpenFailed, UnlockFault::Unclassified),
    ];
    for (kind, fault) in table {
        assert_eq!(classify(None, kind), fault, "{kind:?}");
    }
}

#[test]
fn an_unlock_on_a_profile_open_elsewhere_says_so() {
    assert_eq!(
        unlock_fault(&HandleError::OpenFailed(ProfileError::AlreadyOpen)),
        UnlockFault::OpenElsewhere
    );
}

#[test]
fn an_unlock_this_build_does_not_run_is_target_refused() {
    assert_eq!(
        unlock_fault(&HandleError::OpenFailed(ProfileError::TargetRefused(
            TargetRefused
        ))),
        UnlockFault::TargetRefused
    );
}

#[test]
fn an_unlock_the_key_store_stops_is_unclassified() {
    assert_eq!(
        unlock_fault(&HandleError::OpenFailed(store_cannot_answer())),
        UnlockFault::Unclassified
    );
}

#[test]
fn an_unlock_that_finds_an_unfinished_creation_says_so() {
    assert_eq!(
        unlock_fault(&HandleError::OpenFailed(ProfileError::IncompleteCreation)),
        UnlockFault::IncompleteCreation
    );
}

#[test]
fn any_other_failure_of_an_unlock_is_unclassified() {
    for error in [
        HandleError::OpenFailed(ProfileError::PasswordEncoding),
        HandleError::OpenFailed(ProfileError::RecordMissing),
        HandleError::ActorPanicked,
        HandleError::Spawn(cause()),
    ] {
        assert_eq!(unlock_fault(&error), UnlockFault::Unclassified);
    }
}
