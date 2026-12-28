// SPDX-License-Identifier: AGPL-3.0-only
//! Each value of the account library gives its typed state.
//!
//! The values are those a client can build: unit variants, the errors of the
//! transport, and errors the library returns from a real call that needs no
//! profile. Six rows have no test here because no client can build their
//! value: the two records of an account that do not verify, the key store that lost its key, the username that breaks a rule of
//! its form, the display name the library refuses, and the creation whose
//! memory could not be allocated. The refusal for short memory is built by a
//! real check of a new password under a memory reading the test fixes.

use std::io;
use std::num::NonZeroUsize;
use std::time::{Duration, SystemTime};

use pigeon_crypto::{error::PasswordError, mothers::doubles::FixedMemory};
use pigeon_platform::{SelfTestFailed, target_gate::TargetRefused};
use pigeon_platform::{memory::MemInfo, monotonic::ManualMonotonicClock};
use pigeon_sdk::{
    HandleError, NewPassword, Profile, ProfileError, RecoveryError, RecoverySeed,
    RotationRetryCause, UnfinishedState,
    error::{SdkError, TransportError},
    handle::PublicationState,
    new_device_draft::ProfileEnvironment,
    node_address::{ConnectFailure, NodeAddressError, NodeEndpoint, ReachError},
    profile::{
        FirstRunChoice, MemoryShortfall, NodeFaultCause, ProfileRemoved, ProtectionLevel,
        SetUpRefusal, StoredProfile, StoredRecord, TierOffer, UnlockRefusal,
    },
    recovery::Removal,
};

use super::{
    OpenKind, after_removal, after_the_remains, classify, confirm_fault, create_fault,
    display_name_fault, endpoint_refusal, first_run_choice, hours_until, long_address_refusal,
    lookup_failure, offered_tier, password_not_confirmed, profile_start, protect_refusal,
    publication_state, publish_fault, reach_refusal, removal_wait, removed_because, restore_fault,
    reveal_fault, seed_problem, send_again_fault, session_fault, tier, unlock_fault,
};
use crate::port::chat::Findable;
use crate::port::deletion::{LeftBehind, RemainsEnd, RemainsFault};
use crate::port::devices::RemovalWait;
use crate::port::first_run::OpenStop;
use crate::port::first_run::{
    CharacterPlace, CreateFault, FindFault, GroupPlaces, Leftover, Lookup, LowerTierChoice,
    MemorySize, NamesFault, NodeRefusal, ProfileStart, ProtectRefusal, PublishFault,
    RemovedBecause, RestoreFault, SeedFault, SeedProblem, SeedSheet, SendAgainFault, SessionFault,
    Tier, UnlockFault, Unsendable,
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
        publication_state(Findable::NotPublished),
        PublicationState::NotPublished
    );
    assert_eq!(
        publication_state(Findable::FullUsernameOnly),
        PublicationState::FullHandleOnly
    );
    assert_eq!(
        publication_state(Findable::ByName),
        PublicationState::FindableByName
    );
}

/// The refusal of an empty password: the folder takes a new profile, and that is
/// all the check could still refuse.
fn takes_a_new_profile() -> Result<(), ProfileError> {
    Err(ProfileError::from(PasswordError::Empty))
}

#[test]
fn a_folder_that_takes_a_new_profile_is_fresh() {
    let nothing = Ok(StoredProfile::Nothing);
    let new = takes_a_new_profile();
    assert_eq!(
        profile_start(&nothing, None, Some(&new)),
        ProfileStart::Fresh
    );
}

#[test]
fn a_database_alone_is_nothing_stored_where_a_new_profile_is_refused_as_there_already() {
    let nothing = Ok(StoredProfile::Nothing);
    let there = Err(ProfileError::AlreadyExists);
    assert_eq!(
        profile_start(&nothing, None, Some(&there)),
        ProfileStart::DatabaseAlone
    );
    // No other answer of the folder is that page, whatever a creation says.
    for stored in [
        StoredProfile::Profile,
        StoredProfile::KeyFileWithoutDatabase,
        StoredProfile::UnusableKeyFile,
    ] {
        assert_ne!(
            profile_start(&Ok(stored), None, Some(&there)),
            ProfileStart::DatabaseAlone
        );
    }
}

#[test]
fn a_folder_where_a_creation_is_refused_for_another_cause_is_not_offered_one() {
    let nothing = Ok(StoredProfile::Nothing);
    let target = Err(ProfileError::TargetRefused(TargetRefused));
    assert_eq!(
        profile_start(&nothing, None, Some(&target)),
        ProfileStart::TargetRefused
    );
    let other = Err(ProfileError::RecordMissing);
    for new in [Some(&other), None] {
        assert_eq!(
            profile_start(&nothing, None, new),
            ProfileStart::Unclassified
        );
    }
}

#[test]
fn a_folder_with_a_profile_is_taken() {
    let unreadable = Err(ProfileError::RecordMissing);
    // A hint that cannot be read names no level: nothing is made up.
    for hint in [None, Some(&unreadable)] {
        assert_eq!(
            profile_start(&Ok(StoredProfile::Profile), hint, None),
            ProfileStart::ProfileExists { tier: None }
        );
    }
}

#[test]
fn a_key_file_alone_and_one_that_cannot_be_used_are_told_apart() {
    for (stored, start) in [
        (
            StoredProfile::KeyFileWithoutDatabase,
            ProfileStart::KeyFileAlone,
        ),
        (
            StoredProfile::UnusableKeyFile,
            ProfileStart::UnusableKeyFile,
        ),
    ] {
        assert_eq!(profile_start(&Ok(stored), None, None), start);
    }
}

#[test]
fn a_folder_that_cannot_be_read_is_the_generic_state() {
    for error in [ProfileError::RecordMissing, ProfileError::AlreadyOpen] {
        assert_eq!(
            profile_start(&Err(error), None, None),
            ProfileStart::Unclassified
        );
    }
}

#[test]
fn each_end_of_the_deletion_of_what_was_left_has_its_own_answer() {
    assert_eq!(
        after_the_remains(&Ok(Some(ProfileRemoved::Complete))),
        Ok(())
    );
    assert_eq!(after_the_remains(&Ok(None)), Err(RemainsFault::NotAlone));
    for (removed, end) in [
        (
            Ok(Some(ProfileRemoved::T1ItemKept)),
            RemainsEnd::Left(LeftBehind::KeyStoreEntry),
        ),
        (
            Ok(Some(ProfileRemoved::LocatorKept)),
            RemainsEnd::Left(LeftBehind::KeyStoreNote),
        ),
        (
            Ok(Some(ProfileRemoved::UnusableT1LocatorKept)),
            RemainsEnd::Left(LeftBehind::DamagedNote),
        ),
        (Err(ProfileError::AlreadyOpen), RemainsEnd::OpenElsewhere),
        (Err(ProfileError::RecordMissing), RemainsEnd::NotFinished),
        (
            Err(ProfileError::IncompleteCreation),
            RemainsEnd::NotFinished,
        ),
    ] {
        assert_eq!(
            after_the_remains(&removed),
            Err(RemainsFault::Ended(end)),
            "{removed:?}"
        );
    }
}

#[test]
fn an_address_path_with_no_peer_id_part_is_refused_for_the_missing_id() {
    for typed in [
        "/ip4/127.0.0.1/tcp/4001",
        "/dns4/node.example.org/tcp/4001",
        "/ip4/127.0.0.1/tcp/4001/p2p-circuit",
        "/",
    ] {
        assert_eq!(
            long_address_refusal(typed),
            NodeRefusal::NoPeerId,
            "{typed:?}"
        );
    }
}

#[test]
fn any_other_refused_long_address_is_malformed() {
    for typed in [
        "/ip4/127.0.0.1/tcp/4001/p2p/not-a-peer-id",
        "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA/tcp/2",
        "/ip4/127.0.0.1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA",
        "",
        "not an address",
        "https://example.org/tcp/4001",
    ] {
        assert_eq!(
            long_address_refusal(typed),
            NodeRefusal::Malformed,
            "{typed:?}"
        );
    }
}

#[test]
fn each_rule_of_a_typed_name_and_port_has_its_refusal() {
    for typed in [
        "node.example.org",
        "node.example.org:x",
        "node.example.org:0",
    ] {
        let error = NodeEndpoint::parse(typed).expect_err(typed);
        assert_eq!(endpoint_refusal(error), NodeRefusal::Port, "{typed:?}");
    }
    for typed in [":2049", "no spaces:2049", "a..b:2049", "é.example.org:2049"] {
        let error = NodeEndpoint::parse(typed).expect_err(typed);
        assert_eq!(endpoint_refusal(error), NodeRefusal::Name, "{typed:?}");
    }
    let long = format!("{}:2049", "a".repeat(300));
    let error = NodeEndpoint::parse(&long).expect_err("a name that is too long");
    assert_eq!(endpoint_refusal(error), NodeRefusal::Name);
}

#[test]
fn the_failures_of_the_connection_that_reached_no_node_are_told_apart() {
    let cases = [
        (TransportError::InvalidAddress, NodeRefusal::NoAddress),
        (TransportError::connect(cause()), NodeRefusal::Unreachable),
        (TransportError::TimedOut, NodeRefusal::Unreachable),
        (TransportError::UnexpectedResponse, NodeRefusal::Refused),
    ];
    for (error, expected) in cases {
        assert_eq!(reach_refusal(ReachError::Transport(error), None), expected);
    }
}

#[test]
fn each_failure_the_library_tells_apart_is_its_own_refusal_of_the_node() {
    let cases = [
        (ConnectFailure::DnsLookupFailed, NodeRefusal::LookupFailed),
        (
            ConnectFailure::DestinationRefused,
            NodeRefusal::DestinationRefused,
        ),
        (
            ConnectFailure::ConnectionRefused,
            NodeRefusal::ConnectionRefused,
        ),
        (ConnectFailure::NodeIdChanged, NodeRefusal::IdChanged),
    ];
    for (failure, expected) in cases {
        assert_eq!(
            reach_refusal(ReachError::Connect(failure), None),
            expected,
            "{failure:?}"
        );
    }
}

#[test]
fn a_node_whose_address_with_its_id_is_over_the_cap_is_a_refused_name() {
    assert_eq!(
        reach_refusal(ReachError::Address(NodeAddressError::AddressTooLong), None),
        NodeRefusal::Name
    );
    assert_eq!(
        endpoint_refusal(NodeAddressError::AddressTooLong),
        NodeRefusal::Name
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
fn each_kind_of_a_refused_new_password_is_its_own_state() {
    // The place of a character is attached by the entries of the library that
    // take a new password; a refusal built here has none.
    for (error, expected) in [
        (PasswordError::TooShort, ProtectRefusal::PasswordTooShort),
        (PasswordError::Empty, ProtectRefusal::PasswordTooShort),
        (PasswordError::TooLong, ProtectRefusal::PasswordRefused),
        (
            PasswordError::UnassignedCodePoint,
            ProtectRefusal::PasswordRefused,
        ),
    ] {
        assert_eq!(
            protect_refusal(&ProfileError::from(error)),
            expected,
            "{error:?}"
        );
    }
}

/// The free memory a short-memory check sees, in bytes.
const FREE_BYTES: u64 = 100 << 20;

/// The refusal of a real check of a new password under a memory reading that
/// holds less than the derivation needs.
fn short_memory_error() -> ProfileError {
    let directory = tempfile::tempdir().expect("a folder");
    let reading = MemInfo {
        available: FREE_BYTES,
        total: 16 << 30,
    };
    let environment = ProfileEnvironment::with_ports(
        Box::new(FixedMemory(reading)),
        Box::new(ManualMonotonicClock::stopped()),
    );
    Profile::check_new_in(
        &directory.path().join("profile.db"),
        b"four random words typed here",
        &environment,
    )
    .expect_err("the memory check refuses")
}

/// The shortfall of [`short_memory_error`].
fn short_memory_shortfall() -> MemoryShortfall {
    let refused = short_memory_error();
    let Some(UnlockRefusal::NotEnoughMemory(shortfall)) = refused.unlock_refusal() else {
        panic!("the refusal is not one for memory: {refused:?}");
    };
    shortfall
}

#[test]
fn a_refusal_for_short_memory_names_what_is_needed_and_what_is_free_at_both_steps() {
    let refused = short_memory_error();
    let shortfall = short_memory_shortfall();
    // The free memory is the reading; the need is more than it, so a swap of
    // the two amounts is seen.
    assert_eq!(shortfall.available_bytes(), FREE_BYTES);
    assert!(shortfall.needed_bytes() > shortfall.available_bytes());
    let (needed, available) = (
        MemorySize::bytes(shortfall.needed_bytes()),
        MemorySize::bytes(shortfall.available_bytes()),
    );
    assert_eq!(
        protect_refusal(&refused),
        ProtectRefusal::MemoryShort { needed, available }
    );
    assert_eq!(
        create_fault(&refused),
        CreateFault::MemoryShort { needed, available }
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
    assert_eq!(tier(ProtectionLevel::Hardware), Tier::Hardware);
    assert_eq!(tier(ProtectionLevel::SystemLogin), Tier::SystemLogin);
    assert_eq!(tier(ProtectionLevel::PasswordOnly), Tier::PasswordOnly);
}

#[test]
fn an_offered_level_is_the_tier_of_that_level() {
    for (level, expected) in [
        (ProtectionLevel::Hardware, Tier::Hardware),
        (ProtectionLevel::SystemLogin, Tier::SystemLogin),
        (ProtectionLevel::PasswordOnly, Tier::PasswordOnly),
    ] {
        assert_eq!(offered_tier(TierOffer::Selected(level)), Ok(expected));
    }
}

#[test]
fn a_store_that_cannot_answer_has_no_offered_level_and_is_the_retry() {
    // The retry is the refusal that offers the lower level by an explicit
    // choice; no tier is offered in its place.
    assert_eq!(
        offered_tier(TierOffer::Retry),
        Err(ProtectRefusal::KeyStoreTemporary)
    );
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
fn a_node_that_proves_another_peer_than_its_address_is_unreachable() {
    // The account library wraps it in `TransportError::Connect`, so the
    // client sees a node that did not answer: before signing it spent
    // nothing and the address field is offered again.
    let impostor = TransportError::connect(std::io::Error::other(
        "the node is not the node of its address",
    ));
    assert_eq!(
        publish_fault(&SdkError::Transport(impostor)),
        PublishFault::Unreachable
    );
}

#[test]
fn a_node_that_answers_and_refuses_is_refused() {
    assert_eq!(
        publish_fault(&SdkError::Transport(TransportError::TimestampRefused {
            node_time_ms: 0
        })),
        PublishFault::Refused
    );
}

#[test]
fn an_answer_the_client_cannot_read_is_not_called_a_refusal() {
    assert_eq!(
        publish_fault(&SdkError::Transport(TransportError::UnexpectedResponse)),
        PublishFault::Unclassified
    );
}

#[test]
fn records_that_are_not_served_back_are_their_own_state() {
    assert_eq!(
        publish_fault(&SdkError::NotServedBack),
        PublishFault::NotServedBack
    );
}

#[test]
fn a_node_that_refuses_new_accounts_is_its_own_state() {
    assert_eq!(
        publish_fault(&SdkError::RegistrationClosed),
        PublishFault::RegistrationClosed
    );
}

#[test]
fn a_node_with_no_room_for_accounts_is_its_own_state() {
    assert_eq!(
        publish_fault(&SdkError::AccountLimitReached),
        PublishFault::NodeFull
    );
}

#[test]
fn a_publication_after_the_first_records_were_signed_is_unclassified() {
    assert_eq!(
        publish_fault(&SdkError::FirstRecordsAlreadySigned),
        PublishFault::Unclassified
    );
}

/// The state of an account whose records are signed and not confirmed.
fn unconfirmed() -> UnfinishedState {
    UnfinishedState::Unconfirmed {
        node_address: "/ip4/127.0.0.1/tcp/1/p2p/node-of-a-test".to_owned(),
    }
}

#[test]
fn a_send_that_can_be_tried_again_names_what_happened() {
    let cases = [
        (
            SdkError::Transport(TransportError::InvalidAddress),
            PublishFault::AddressRefused,
        ),
        (
            SdkError::Transport(TransportError::connect(cause())),
            PublishFault::Unreachable,
        ),
        (
            SdkError::Transport(TransportError::TimedOut),
            PublishFault::Unreachable,
        ),
        (
            SdkError::Transport(TransportError::TimestampRefused { node_time_ms: 0 }),
            PublishFault::Refused,
        ),
        (
            SdkError::RegistrationClosed,
            PublishFault::RegistrationClosed,
        ),
        (SdkError::AccountLimitReached, PublishFault::NodeFull),
        (SdkError::NotServedBack, PublishFault::NotServedBack),
        // The state still says the records are here: the button stays.
        (SdkError::FirstRecordsNotKept, PublishFault::Unclassified),
        (SdkError::NoNodeAddress, PublishFault::Unclassified),
    ];
    for (error, fault) in cases {
        assert_eq!(
            send_again_fault(&unconfirmed(), &error),
            SendAgainFault::NotConfirmed(fault),
            "{error:?}"
        );
    }
}

#[test]
fn a_send_that_can_never_succeed_is_told_apart_by_its_cause() {
    for (error, why) in [
        (SdkError::OwnDeviceRemoved, Unsendable::DeviceRemoved),
        (
            SdkError::KeptFirstRecordsDoNotMatch,
            Unsendable::RecordsDoNotMatch,
        ),
        (SdkError::CustodyLedgerMalformed, Unsendable::Damaged),
    ] {
        assert_eq!(
            send_again_fault(&unconfirmed(), &error),
            SendAgainFault::Unsendable(why),
            "{error:?}"
        );
    }
}

#[test]
fn a_device_that_holds_no_records_is_never_signed_whatever_the_error() {
    for error in [
        SdkError::FirstRecordsNotKept,
        SdkError::NotServedBack,
        SdkError::Transport(TransportError::TimedOut),
    ] {
        assert_eq!(
            send_again_fault(&UnfinishedState::NotSigned, &error),
            SendAgainFault::NeverSigned,
            "{error:?}"
        );
    }
}

#[test]
fn what_a_removal_left_comes_from_the_folder_and_never_from_the_error() {
    let refused = || Err(ProfileError::NotNeverSigned);
    let could_not_read = || Err(ProfileError::RecordMissing);
    // What the folder holds decides, whatever came of the removal.
    for removed in [
        None,
        Some(Ok(ProfileRemoved::Complete)),
        Some(Ok(ProfileRemoved::T1ItemKept)),
        Some(refused()),
        Some(Err(ProfileError::AlreadyOpen)),
        Some(could_not_read()),
    ] {
        for (stored, left) in [
            (Ok(StoredProfile::Profile), Leftover::Account),
            (Ok(StoredProfile::KeyFileWithoutDatabase), Leftover::KeyFile),
            (Ok(StoredProfile::UnusableKeyFile), Leftover::NotRead),
            (Err(ProfileError::RecordMissing), Leftover::NotRead),
        ] {
            assert_eq!(
                after_removal(&stored, removed.as_ref()),
                Err(left),
                "{stored:?} {removed:?}"
            );
        }
    }
    // Over an empty folder a removal that ended says what it left beside the
    // files. One that did not end may have left the entry, whatever stopped it.
    for (removed, expected) in [
        (None, Ok(())),
        (
            Some(refused()),
            Err(Leftover::KeyStore(LeftBehind::KeyStoreEntry)),
        ),
        (
            Some(could_not_read()),
            Err(Leftover::KeyStore(LeftBehind::KeyStoreEntry)),
        ),
        (Some(Ok(ProfileRemoved::Complete)), Ok(())),
        (
            Some(Ok(ProfileRemoved::T1ItemKept)),
            Err(Leftover::KeyStore(LeftBehind::KeyStoreEntry)),
        ),
        (
            Some(Ok(ProfileRemoved::LocatorKept)),
            Err(Leftover::KeyStore(LeftBehind::KeyStoreNote)),
        ),
        (
            Some(Ok(ProfileRemoved::UnusableT1LocatorKept)),
            Err(Leftover::KeyStore(LeftBehind::DamagedNote)),
        ),
    ] {
        assert_eq!(
            after_removal(&Ok(StoredProfile::Nothing), removed.as_ref()),
            expected,
            "{removed:?}"
        );
    }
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
        session_fault(&store_cannot_answer()),
        SessionFault::KeyStoreTemporary
    );
}

#[test]
fn any_other_error_of_the_open_is_the_generic_state() {
    assert_eq!(
        session_fault(&ProfileError::AlreadyOpen),
        SessionFault::Unclassified
    );
}

#[test]
fn a_node_that_does_not_answer_the_display_name_is_unreachable() {
    assert_eq!(
        display_name_fault(&HandleError::Sdk(SdkError::Transport(
            TransportError::TimedOut
        ))),
        NamesFault::Unreachable
    );
    assert_eq!(
        display_name_fault(&HandleError::Sdk(SdkError::Transport(
            TransportError::connect(cause())
        ))),
        NamesFault::Unreachable
    );
}

#[test]
fn a_node_that_refuses_the_display_name_is_refused() {
    assert_eq!(
        display_name_fault(&HandleError::Sdk(SdkError::Transport(
            TransportError::UnexpectedResponse
        ))),
        NamesFault::Refused
    );
}

#[test]
fn any_other_error_of_the_display_name_is_the_generic_state() {
    assert_eq!(
        display_name_fault(&HandleError::Closed),
        NamesFault::Unclassified
    );
    assert_eq!(
        display_name_fault(&HandleError::Busy),
        NamesFault::Unclassified
    );
    assert_eq!(
        display_name_fault(&HandleError::Sdk(SdkError::NoNodeAddress)),
        NamesFault::Unclassified
    );
    assert_eq!(
        display_name_fault(&HandleError::Sdk(SdkError::Transport(
            TransportError::InvalidAddress
        ))),
        NamesFault::Unclassified
    );
}

/// Every kind of a failed open.
const OPEN_KINDS: [OpenKind; 9] = [
    OpenKind::Damaged,
    OpenKind::NoPassword,
    OpenKind::Stopped(OpenStop::Files),
    OpenKind::Stopped(OpenStop::RecordMissing),
    OpenKind::Stopped(OpenStop::SelfTest),
    OpenKind::AlreadyOpen,
    OpenKind::TargetRefused,
    OpenKind::IncompleteCreation,
    OpenKind::Other,
];

/// The refusals of an unlock that carry no value.
const PLAIN_REFUSALS: [(UnlockRefusal, UnlockFault); 7] = [
    (
        UnlockRefusal::WrongPasswordOrFactor,
        UnlockFault::WrongPasswordOrFactor,
    ),
    (UnlockRefusal::AllocFailed, UnlockFault::AllocFailed),
    (UnlockRefusal::Temporary, UnlockFault::KeyStoreTemporary),
    (UnlockRefusal::AnotherKeyStore, UnlockFault::AnotherKeyStore),
    (
        UnlockRefusal::AdapterFault,
        UnlockFault::KeyStoreAdapterFault,
    ),
    (
        UnlockRefusal::KeyOfAnotherBuild,
        UnlockFault::KeyOfAnotherBuild,
    ),
    (UnlockRefusal::KeyLost, UnlockFault::KeyLost),
];

#[test]
fn each_refusal_of_an_unlock_is_its_own_fault_whatever_the_kind_of_the_failure() {
    for kind in OPEN_KINDS {
        for (refusal, fault) in PLAIN_REFUSALS {
            assert_eq!(classify(Some(refusal), kind), fault, "{refusal:?} {kind:?}");
        }
    }
}

#[test]
fn a_key_store_that_cannot_answer_is_never_shown_as_a_lost_key() {
    for kind in OPEN_KINDS {
        let fault = classify(Some(UnlockRefusal::Temporary), kind);
        assert_eq!(fault, UnlockFault::KeyStoreTemporary, "{kind:?}");
        assert_ne!(fault, UnlockFault::KeyLost, "{kind:?}");
    }
}

#[test]
fn a_refusal_for_short_memory_names_what_the_unlock_needs_and_what_is_free() {
    let shortfall = short_memory_shortfall();
    let (needed, available) = (
        MemorySize::bytes(shortfall.needed_bytes()),
        MemorySize::bytes(shortfall.available_bytes()),
    );
    for kind in OPEN_KINDS {
        assert_eq!(
            classify(Some(UnlockRefusal::NotEnoughMemory(shortfall)), kind),
            UnlockFault::MemoryShort { needed, available },
            "{kind:?}"
        );
    }
    assert!(shortfall.needed_bytes() > shortfall.available_bytes());
}

#[test]
fn each_kind_with_no_refusal_gives_its_unlock_fault() {
    let table = [
        (OpenKind::AlreadyOpen, UnlockFault::OpenElsewhere),
        (OpenKind::TargetRefused, UnlockFault::TargetRefused),
        (
            OpenKind::IncompleteCreation,
            UnlockFault::IncompleteCreation,
        ),
        (OpenKind::Damaged, UnlockFault::Damaged),
        (OpenKind::NoPassword, UnlockFault::WrongPasswordOrFactor),
        (
            OpenKind::Stopped(OpenStop::Files),
            UnlockFault::Stopped(OpenStop::Files),
        ),
        (
            OpenKind::Stopped(OpenStop::RecordMissing),
            UnlockFault::Stopped(OpenStop::RecordMissing),
        ),
        (
            OpenKind::Stopped(OpenStop::SelfTest),
            UnlockFault::Stopped(OpenStop::SelfTest),
        ),
        (OpenKind::Other, UnlockFault::Unclassified),
    ];
    for (kind, fault) in table {
        assert_eq!(classify(None, kind), fault, "{kind:?}");
    }
}

#[test]
fn an_unlock_on_a_profile_open_elsewhere_says_so() {
    assert_eq!(
        unlock_fault(&ProfileError::AlreadyOpen),
        UnlockFault::OpenElsewhere
    );
}

#[test]
fn an_unlock_this_build_does_not_run_is_target_refused() {
    assert_eq!(
        unlock_fault(&ProfileError::TargetRefused(TargetRefused)),
        UnlockFault::TargetRefused
    );
}

#[test]
fn an_unlock_the_key_store_stops_is_unclassified() {
    assert_eq!(
        unlock_fault(&store_cannot_answer()),
        UnlockFault::Unclassified
    );
}

#[test]
fn an_unlock_that_finds_an_unfinished_creation_says_so() {
    assert_eq!(
        unlock_fault(&ProfileError::IncompleteCreation),
        UnlockFault::IncompleteCreation
    );
}

#[test]
fn a_text_that_is_no_password_is_told_as_a_wrong_one() {
    assert_eq!(
        unlock_fault(&ProfileError::PasswordEncoding),
        UnlockFault::WrongPasswordOrFactor
    );
    let Err(HandleError::PasswordUnchanged(short)) = NewPassword::new("short") else {
        panic!("a short password is refused");
    };
    assert!(matches!(short, ProfileError::Password(_)), "{short:?}");
    assert_eq!(unlock_fault(&short), UnlockFault::WrongPasswordOrFactor);
}

#[test]
fn a_self_test_that_failed_is_told_as_that() {
    assert_eq!(
        unlock_fault(&ProfileError::from(SelfTestFailed)),
        UnlockFault::Stopped(OpenStop::SelfTest)
    );
}

#[test]
fn a_record_that_is_missing_is_told_as_that() {
    assert_eq!(
        unlock_fault(&ProfileError::RecordMissing),
        UnlockFault::Stopped(OpenStop::RecordMissing)
    );
}

#[test]
fn any_other_failure_of_an_unlock_is_unclassified() {
    assert_eq!(
        unlock_fault(&ProfileError::LockPoisoned),
        UnlockFault::Unclassified
    );
}

#[test]
fn only_a_stored_record_that_cannot_be_read_is_called_damaged() {
    assert_eq!(
        unlock_fault(&ProfileError::StoredRecordMalformed(
            StoredRecord::PendingPublication
        )),
        UnlockFault::Damaged
    );
    for error in [
        ProfileError::RecordMissing,
        ProfileError::IncompleteCreation,
        ProfileError::AlreadyOpen,
    ] {
        assert_ne!(unlock_fault(&error), UnlockFault::Damaged, "{error:?}");
    }
}

/// Why the library does not take `typed` as a recovery seed.
fn refused_seed(typed: &str) -> SeedProblem {
    match RecoverySeed::parse(typed) {
        Ok(_) => panic!("the text is a seed"),
        Err(error) => seed_problem(&error),
    }
}

#[test]
fn each_refusal_of_a_typed_seed_is_its_own_problem() {
    assert_eq!(refused_seed("abcd"), SeedProblem::TooShort);
    assert_eq!(refused_seed(&"a".repeat(81)), SeedProblem::TooLong);
    assert_eq!(refused_seed(&"a".repeat(70)), SeedProblem::BetweenForms);
    // The library counts from 0 and the person from 1.
    let place = NonZeroUsize::new(3).expect("not zero");
    assert_eq!(
        refused_seed("ab!d"),
        SeedProblem::Character(CharacterPlace::new(place))
    );
    // The error that is no refusal of the text.
    assert_eq!(
        seed_problem(&RecoveryError::NoIdentity),
        SeedProblem::Unclassified
    );
}

#[test]
fn the_groups_whose_check_letter_does_not_fit_are_named_as_on_paper() {
    let mut pending = pigeon_sdk::begin_identity().expect("a seed can be made");
    let groups: Vec<(String, String)> = pending
        .expose_for_display(|text| {
            SeedSheet::new(text).map(|sheet| {
                sheet
                    .groups()
                    .map(|group| (group.data.to_owned(), group.check.to_owned()))
                    .collect()
            })
        })
        .expect("the first display works")
        .expect("a sheet of 16 groups");
    let mut typed = String::new();
    for (index, (data, check)) in groups.iter().enumerate() {
        typed.push_str(data);
        let other = if check == "a" { "b" } else { "a" };
        typed.push_str(if [1, 15].contains(&index) {
            other
        } else {
            check
        });
    }
    assert_eq!(
        refused_seed(&typed),
        SeedProblem::Groups(GroupPlaces::new(vec![2, 16]))
    );
}

#[test]
fn a_node_with_no_identity_for_the_seed_has_no_account_and_that_is_no_fault() {
    assert_eq!(
        lookup_failure(&RecoveryError::NoIdentity),
        Ok(Lookup::NoAccount)
    );
}

#[test]
fn each_failure_of_the_lookup_is_told_apart() {
    let transport = |error| RecoveryError::Sdk(SdkError::Transport(error));
    for (error, fault) in [
        (
            RecoveryError::DeviceListMissing,
            FindFault::DeviceListMissing,
        ),
        (transport(TransportError::TimedOut), FindFault::Unreachable),
        (
            transport(TransportError::connect(cause())),
            FindFault::Unreachable,
        ),
        (
            transport(TransportError::InvalidAddress),
            FindFault::AddressRefused,
        ),
        (
            transport(TransportError::TimestampRefused { node_time_ms: 1 }),
            FindFault::Refused,
        ),
        (
            transport(TransportError::UnexpectedResponse),
            FindFault::Unclassified,
        ),
        // The errors of the restore that follows a found account.
        (RecoveryError::DeviceIdTaken, FindFault::Unclassified),
        (RecoveryError::GateRefused, FindFault::Unclassified),
        (
            RecoveryError::Profile(store_cannot_answer()),
            FindFault::Unclassified,
        ),
    ] {
        assert_eq!(lookup_failure(&error), Err(fault), "{error:?}");
    }
}

/// The time of the tests of a restore.
fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)
}

#[test]
fn each_failure_of_a_restore_is_told_apart() {
    let transport = |error| RecoveryError::Sdk(SdkError::Transport(error));
    let profile = RecoveryError::Profile;
    for (error, fault) in [
        (RecoveryError::DeviceIdTaken, RestoreFault::DevicesChanged),
        (
            RecoveryError::DeviceListConflict,
            RestoreFault::ListNotTaken,
        ),
        (
            RecoveryError::VersionFloorNotReached,
            RestoreFault::ListNotTaken,
        ),
        (RecoveryError::StaleNotConfirmed, RestoreFault::ListNotTaken),
        (
            RecoveryError::ListingNotConfirmed,
            RestoreFault::DeviceNotListed,
        ),
        (RecoveryError::DeviceRemoved, RestoreFault::DeviceRemoved),
        (
            RecoveryError::Sdk(SdkError::OwnDeviceRemoved),
            RestoreFault::RemovalNotShown,
        ),
        (
            RecoveryError::RevocationNotServed,
            RestoreFault::RemovalNotShown,
        ),
        (
            RecoveryError::RemovalNotShown,
            RestoreFault::RemovalNotShown,
        ),
        (
            refused_step(NodeFaultCause::BeyondWindow),
            RestoreFault::Stuck,
        ),
        (
            profile(ProfileError::AlreadyExists),
            RestoreFault::ProfileExists,
        ),
        (
            profile(ProfileError::AlreadyOpen),
            RestoreFault::OpenElsewhere,
        ),
        (
            profile(ProfileError::IncompleteCreation),
            RestoreFault::NoProfile,
        ),
        (
            profile(ProfileError::AccountMismatch),
            RestoreFault::OtherAccount,
        ),
        (profile(short_memory_error()), RestoreFault::Memory),
        (
            profile(store_cannot_answer()),
            RestoreFault::KeyStoreTemporary,
        ),
        (
            RecoveryError::DeviceListMissing,
            RestoreFault::Node(FindFault::DeviceListMissing),
        ),
        (
            transport(TransportError::TimedOut),
            RestoreFault::Node(FindFault::Unreachable),
        ),
        (
            transport(TransportError::InvalidAddress),
            RestoreFault::Node(FindFault::AddressRefused),
        ),
        (
            transport(TransportError::TimestampRefused { node_time_ms: 1 }),
            RestoreFault::Node(FindFault::Refused),
        ),
    ] {
        assert_eq!(restore_fault(&error, now()), fault, "{error:?}");
    }
}

/// The refusal of the last step of a restore for `cause`.
fn refused_step(cause: NodeFaultCause) -> RecoveryError {
    RecoveryError::Profile(ProfileError::PublicationNodeFault {
        node_address: String::new(),
        cause,
    })
}

#[test]
fn only_the_refusal_the_library_lets_a_person_give_up_is_told_as_stuck() {
    for cause in [
        NodeFaultCause::NoCurrentReported,
        NodeFaultCause::NoSuccessor,
        NodeFaultCause::StaleAfterResign,
    ] {
        assert_eq!(
            restore_fault(&refused_step(cause), now()),
            RestoreFault::LastStepRefused,
            "{cause:?}"
        );
    }
}

#[test]
fn a_password_that_can_be_typed_again_keeps_the_question_and_any_other_refusal_ends_it() {
    // A wrong password is read from a real profile in `tests/sdk_backend.rs`.
    let memory = password_not_confirmed(&RecoveryError::Profile(short_memory_error()));
    assert!(
        matches!(memory, Some(UnlockFault::MemoryShort { .. })),
        "{memory:?}"
    );
    for error in [
        RecoveryError::Profile(ProfileError::AlreadyOpen),
        RecoveryError::Profile(ProfileError::IncompleteCreation),
        RecoveryError::Profile(ProfileError::ListingUnconfirmed),
        RecoveryError::Profile(store_cannot_answer()),
        RecoveryError::DeviceRemoved,
        RecoveryError::PublicationNotStuck,
    ] {
        assert_eq!(password_not_confirmed(&error), None, "{error:?}");
    }
}

#[test]
fn a_failure_with_no_words_of_its_own_is_not_given_the_words_of_another() {
    for error in [
        RecoveryError::NoIdentity,
        RecoveryError::GateRefused,
        RecoveryError::NotARecoveryLeftover,
        RecoveryError::LeftoverIsListed,
        RecoveryError::ListingAlreadyConfirmed,
        RecoveryError::PublicationNotStuck,
        RecoveryError::Sdk(SdkError::NotServedBack),
        RecoveryError::Sdk(SdkError::Transport(TransportError::UnexpectedResponse)),
        RecoveryError::Profile(ProfileError::ListingUnconfirmed),
    ] {
        assert_eq!(
            restore_fault(&error, now()),
            RestoreFault::Unclassified,
            "{error:?}"
        );
    }
}

#[test]
fn a_restore_of_another_node_names_that_node_and_the_hours_that_are_left() {
    let address = "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
    let at = |node_address: &str| RecoveryError::PublicationForAnotherNode {
        node_address: node_address.to_owned(),
        node_peer_id: Vec::new(),
        may_move_after: 1_000_000 + 2 * 3600 + 1,
    };
    let RestoreFault::OtherNode { node, hours } = restore_fault(&at(address), now()) else {
        panic!("the node is not named");
    };
    assert_eq!(node.text(), address);
    assert_eq!(hours, 3);
}

#[test]
fn the_wait_is_whole_hours_and_never_none() {
    for (then, hours) in [
        (1_000_000 + 24 * 3600, 24),
        (1_000_000 + 3601, 2),
        (1_000_000 + 3600, 1),
        (1_000_000 + 1, 1),
        (1_000_000, 1),
        (0, 1),
    ] {
        assert_eq!(hours_until(then, now()), hours, "{then}");
    }
}

#[test]
fn each_reason_for_a_removed_restore_is_kept() {
    for (removal, because) in [
        (Removal::NothingWasSent, RemovedBecause::NothingWasSent),
        (Removal::KeyRevoked, RemovedBecause::KeyRevoked),
    ] {
        assert_eq!(removed_because(removal), because);
    }
}

#[test]
fn each_cause_of_a_rotation_that_waits_is_why_the_removal_is_not_finished() {
    for (cause, wait) in [
        (RotationRetryCause::Refused, RemovalWait::Refused),
        (RotationRetryCause::LocalFailure, RemovalWait::LocalFailure),
        (RotationRetryCause::NoAnswer, RemovalWait::NoAnswer),
        (RotationRetryCause::QuotaExceeded, RemovalWait::NoAnswer),
        (
            RotationRetryCause::GrantMessages,
            RemovalWait::ContactsNotTold,
        ),
    ] {
        assert_eq!(removal_wait(cause), wait, "{cause:?}");
    }
}
