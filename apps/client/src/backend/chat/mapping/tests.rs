// SPDX-License-Identifier: AGPL-3.0-only
//! The chat mapping, one test per row, built from values a client can make.
//! A store failure and a verified contact trust cannot be built outside the
//! library: those rows are proven by the generic arm and the safe default.

use std::io;

use pigeon_sdk::handle::{
    FullHandleError, HandleNameError, PublicationState, TypedSafetyNumberError,
};
use pigeon_sdk::node_address::ConnectFailure;
use pigeon_sdk::profile::{HistoryWriteError, username::UsernameError};
use pigeon_sdk::{
    ContactCardError, ContactTrust, ContactTrustState, HandleError, KeptNodesChange,
    error::{SdkError, TransportError, TrustError},
};

use super::{
    InboxError, add_card_fault, add_fault, card_fault, find_fault, findable, inbox_error,
    list_fault, listed_trust, may_be_kept, no_inbox_fault, nodes_changed, not_saved_why,
    number_fault, paste_fault, start_fault, trust, trust_read, typed_number_fault,
};
use crate::model::first_run::strings::Notice;
use crate::model::shell::strings::add::add_fault as add_words;
use crate::port::chat::{
    AddFault, CardFault, FindFault, Findable, ListFault, NodesChange, NotSavedWhy, NumberFault,
    PasteFault, SendFault, StartFault, Trust,
};
use crate::test_probes::english;
use crate::text::Language;

fn cause() -> io::Error {
    io::Error::other("made by a test")
}

fn transport(error: TransportError) -> HandleError {
    HandleError::Sdk(SdkError::Transport(error))
}

#[test]
fn a_closed_or_broken_account_is_closed_for_every_call() {
    for error in [HandleError::Closed, HandleError::ActorPanicked] {
        assert_eq!(start_fault(&error), StartFault::Closed);
        assert_eq!(list_fault(&error), ListFault::Closed);
        assert_eq!(inbox_error(&error), InboxError::Closed);
    }
}

#[test]
fn only_new_nodes_of_a_contact_held_before_are_a_change_to_tell() {
    for (change, had, told) in [
        (KeptNodesChange::Replaced, true, NodesChange::Card),
        (KeptNodesChange::Stored, true, NodesChange::Card),
        // The first add of a contact changes the way to nobody.
        (KeptNodesChange::Stored, false, NodesChange::None),
        (KeptNodesChange::Unchanged, true, NodesChange::None),
        // An add by username: the nodes of a card are gone, or there were none.
        (KeptNodesChange::Removed, true, NodesChange::OwnNode),
        (KeptNodesChange::None, true, NodesChange::None),
        (KeptNodesChange::None, false, NodesChange::None),
    ] {
        assert_eq!(nodes_changed(change, had), told, "{change:?} {had}");
    }
}

#[test]
fn a_node_that_does_not_answer_the_open_is_unreachable() {
    for error in [
        TransportError::build(cause()),
        TransportError::connect(cause()),
        TransportError::request(cause()),
        TransportError::TimedOut,
    ] {
        assert_eq!(start_fault(&transport(error)), StartFault::Unreachable);
    }
}

#[test]
fn a_node_that_refuses_the_open_is_refused() {
    for error in [
        TransportError::UnexpectedResponse,
        TransportError::TimestampRefused { node_time_ms: 0 },
    ] {
        assert_eq!(start_fault(&transport(error)), StartFault::Refused);
    }
    assert_eq!(
        start_fault(&HandleError::Sdk(SdkError::RegistrationRefused)),
        StartFault::Refused
    );
}

#[test]
fn a_node_that_takes_no_new_accounts_is_named_at_the_open() {
    let closed = HandleError::Sdk(SdkError::RegistrationClosed);
    assert_eq!(start_fault(&closed), StartFault::RegistrationClosed);
    assert_eq!(
        no_inbox_fault(Some(start_fault(&closed))),
        SendFault::Refused
    );
    // The control: only the library says that it was the first inbox there. The
    // same answer of the node to a later one is a refusal with no cause.
    let later = TransportError::Rejected(pigeon_proto::mailbox_v1::ErrorCode::RegistrationClosed);
    assert_eq!(start_fault(&transport(later)), StartFault::Refused);
}

#[test]
fn an_address_refused_before_a_dial_is_no_guess() {
    assert_eq!(
        start_fault(&transport(TransportError::InvalidAddress)),
        StartFault::Unclassified
    );
}

#[test]
fn a_removed_device_says_so() {
    let error = HandleError::Sdk(SdkError::OwnDeviceRemoved);
    assert_eq!(start_fault(&error), StartFault::DeviceRemoved);
    assert_eq!(inbox_error(&error), InboxError::DeviceRemoved);
}

#[test]
fn anything_else_is_the_generic_state_of_its_call() {
    for error in [HandleError::Busy, HandleError::ReceiverLimit] {
        assert_eq!(start_fault(&error), StartFault::Unclassified);
        assert_eq!(list_fault(&error), ListFault::Unclassified);
    }
    assert_eq!(inbox_error(&HandleError::ReceiverLimit), InboxError::Other);
}

#[test]
fn an_empty_window_is_idle_and_a_silent_node_is_unreachable() {
    assert_eq!(
        inbox_error(&HandleError::Sdk(SdkError::NothingReceived)),
        InboxError::Idle
    );
    assert_eq!(
        inbox_error(&transport(TransportError::TimedOut)),
        InboxError::Unreachable
    );
    assert_eq!(
        inbox_error(&transport(TransportError::UnexpectedResponse)),
        InboxError::Unreachable
    );
}

#[test]
fn a_full_queue_has_its_own_step_and_an_unknown_receiver_none() {
    assert_eq!(inbox_error(&HandleError::Busy), InboxError::Busy);
    assert_eq!(
        inbox_error(&HandleError::UnknownReceiver),
        InboxError::Other
    );
}

#[test]
fn a_list_that_changed_under_a_read_has_its_own_fault() {
    for error in [
        HandleError::ContactListChanged,
        HandleError::ConversationListChanged,
        HandleError::MessageRequestsChanged,
    ] {
        assert_eq!(list_fault(&error), ListFault::Changed);
    }
}

#[test]
fn a_row_of_the_list_shows_its_state_and_a_changed_one_asks_for_a_read() {
    assert_eq!(
        listed_trust(ContactTrustState::Verified),
        Some(Trust::Verified)
    );
    assert_eq!(
        listed_trust(ContactTrustState::NotVerified),
        Some(Trust::NotVerified)
    );
    // The list says only that the keys changed, not whether the contact was verified: that
    // decides whether sending is paused, so it is read for the contact.
    assert_eq!(listed_trust(ContactTrustState::KeysChanged), None);
}

#[test]
fn a_listed_contact_takes_the_trust_the_library_read() {
    assert_eq!(trust(Some(ContactTrust::default())), Trust::NotVerified);
    assert_eq!(
        trust(Some(ContactTrust::default())),
        trust_read(ContactTrust::default())
    );
}

#[test]
fn changed_keys_whose_trust_cannot_be_read_pause_sending() {
    assert_eq!(trust(None), Trust::KeysChangedVerified);
}

#[test]
fn each_publication_state_is_one_findability() {
    assert_eq!(findable(None), Findable::NotPublished);
    assert_eq!(
        findable(Some(PublicationState::NotPublished)),
        Findable::NotPublished
    );
    assert_eq!(
        findable(Some(PublicationState::FullHandleOnly)),
        Findable::FullUsernameOnly
    );
    assert_eq!(
        findable(Some(PublicationState::FindableByName)),
        Findable::ByName
    );
}

fn unreachable_errors() -> [TransportError; 4] {
    [
        TransportError::build(cause()),
        TransportError::connect(cause()),
        TransportError::request(cause()),
        TransportError::TimedOut,
    ]
}

#[test]
fn a_closed_account_is_closed_for_the_calls_of_the_add_flow() {
    for error in [HandleError::Closed, HandleError::ActorPanicked] {
        assert_eq!(card_fault(&error), CardFault::Closed);
        assert_eq!(find_fault(&error), FindFault::Closed);
        assert_eq!(add_fault(&error), AddFault::Closed);
        assert_eq!(number_fault(&error), NumberFault::Closed);
    }
}

#[test]
fn a_node_that_does_not_answer_is_unreachable_for_card_search_and_add() {
    for error in unreachable_errors() {
        assert_eq!(card_fault(&transport(error)), CardFault::Unreachable);
    }
    for error in unreachable_errors() {
        assert_eq!(find_fault(&transport(error)), FindFault::Unreachable);
    }
    for error in unreachable_errors() {
        let error = HandleError::Username(UsernameError::Transport(error));
        assert_eq!(find_fault(&error), FindFault::Unreachable);
    }
    for error in unreachable_errors() {
        assert_eq!(add_fault(&transport(error)), AddFault::Unreachable);
    }
}

#[test]
fn a_node_that_refuses_is_refused_for_card_search_and_add() {
    let refused = || TransportError::UnexpectedResponse;
    assert_eq!(card_fault(&transport(refused())), CardFault::Refused);
    // This one says what the node did not confirm: it has its own words.
    assert_eq!(
        card_fault(&HandleError::Sdk(SdkError::IntroNodeLacksKeys)),
        CardFault::KeysNotConfirmed
    );
    assert_eq!(find_fault(&transport(refused())), FindFault::Refused);
    let error = HandleError::Username(UsernameError::Transport(refused()));
    assert_eq!(find_fault(&error), FindFault::Refused);
    assert_eq!(add_fault(&transport(refused())), AddFault::Refused);
}

#[test]
fn an_address_refused_before_any_dial_is_unclassified() {
    let error = || transport(TransportError::InvalidAddress);
    assert_eq!(card_fault(&error()), CardFault::Unclassified);
    assert_eq!(find_fault(&error()), FindFault::Unclassified);
    assert_eq!(add_fault(&error()), AddFault::Unclassified);
}

/// The words of `notice` in English and in Spanish, the title before the text.
fn words(notice: Notice) -> [String; 2] {
    let english = english();
    let spanish = english.in_language(Language::SPANISH);
    [english, spanish]
        .map(|texts| format!("{} {}", texts.plain(notice.title), texts.plain(notice.text)))
}

#[test]
fn a_card_whose_node_is_at_an_address_that_is_not_public_says_so_and_asks_for_another_card() {
    let refused = || transport(TransportError::connect(ConnectFailure::DestinationRefused));
    assert_eq!(
        words(add_words(add_card_fault(&refused()))),
        [
            "The contact was not added. The node in this card is at an address that is not public, so Pigeon Swarm did not connect to it. Ask this person for a card with a public address.",
            "No se añadió el contacto. El nodo de esta tarjeta está en una dirección que no es pública, así que Pigeon Swarm no se conectó a él. Pide a esta persona una tarjeta con una dirección pública.",
        ]
    );
    assert_eq!(add_card_fault(&refused()), AddFault::AddressNotPublic);
    // The add of a search result asks the own node: its words stay.
    assert_eq!(add_fault(&refused()), AddFault::Unreachable);
}

#[test]
fn every_other_failure_of_the_add_of_a_card_is_the_one_of_any_add() {
    for failure in [
        ConnectFailure::DnsLookupFailed,
        ConnectFailure::ConnectionRefused,
        ConnectFailure::NodeIdChanged,
    ] {
        let error = transport(TransportError::connect(failure));
        assert_eq!(add_card_fault(&error), AddFault::Unreachable, "{failure:?}");
    }
    // The state counts only as the cause of a connection that was not made.
    let request = TransportError::request(ConnectFailure::DestinationRefused);
    let rows = [
        (transport(request), AddFault::Unreachable),
        (transport(TransportError::TimedOut), AddFault::Unreachable),
        (
            transport(TransportError::connect(cause())),
            AddFault::Unreachable,
        ),
        (
            transport(TransportError::InvalidAddress),
            AddFault::Unclassified,
        ),
        (
            transport(TransportError::UnexpectedResponse),
            AddFault::Refused,
        ),
        (HandleError::Closed, AddFault::Closed),
        (
            HandleError::Sdk(SdkError::OwnListAsContactList),
            AddFault::OwnAccount,
        ),
    ];
    for (error, fault) in rows {
        assert_eq!(add_card_fault(&error), fault, "{error:?}");
        assert_eq!(add_fault(&error), fault, "{error:?}");
    }
}

#[test]
fn a_full_queue_leaves_the_search_unfinished() {
    assert_eq!(find_fault(&HandleError::Busy), FindFault::NotComplete);
}

#[test]
fn a_fault_after_the_sign_is_told_apart_from_a_text_that_is_no_username() {
    let name = HandleNameError::InvalidCharacter;
    let rows = [
        (HandleError::UsernameName(name), FindFault::Format),
        (
            HandleError::FullHandle(FullHandleError::TooLong),
            FindFault::Format,
        ),
        (
            HandleError::FullHandle(FullHandleError::MissingTag),
            FindFault::Format,
        ),
        (
            HandleError::FullHandle(FullHandleError::Name(name)),
            FindFault::Format,
        ),
        (
            HandleError::FullHandle(FullHandleError::BadTag),
            FindFault::Suffix,
        ),
        (
            HandleError::FullHandle(FullHandleError::SeveralSeparators),
            FindFault::Suffix,
        ),
    ];
    for (error, fault) in rows {
        assert_eq!(find_fault(&error), fault, "{error:?}");
    }
}

#[test]
fn records_that_do_not_check_the_own_account_and_a_removed_device_have_their_add_fault() {
    let rows = [
        (SdkError::IntroNodeLacksKeys, AddFault::RecordsDidNotCheck),
        (SdkError::OwnListAsContactList, AddFault::OwnAccount),
        (SdkError::OwnDeviceRemoved, AddFault::DeviceRemoved),
        (SdkError::NoNodeAddress, AddFault::Unclassified),
    ];
    for (error, fault) in rows {
        assert_eq!(add_fault(&HandleError::Sdk(error)), fault);
    }
}

#[test]
fn an_add_refused_for_the_request_or_the_full_history_has_a_fault_of_its_own() {
    let history = |error| HandleError::Sdk(SdkError::HistoryWrite(error));
    let rows = [
        (
            HandleError::MessageRequestDamaged,
            AddFault::RequestUnreadable,
        ),
        (
            HandleError::Sdk(SdkError::ChangedIdentityNotAccepted),
            AddFault::KeysChanged,
        ),
        (
            history(HistoryWriteError::ConversationFull),
            AddFault::HistoryFull,
        ),
        (
            history(HistoryWriteError::ProfileFull),
            AddFault::HistoryFull,
        ),
        // A write that failed for another reason is no full history.
        (history(HistoryWriteError::Damaged), AddFault::Unclassified),
        (
            history(HistoryWriteError::Unavailable),
            AddFault::Unclassified,
        ),
    ];
    for (error, fault) in rows {
        assert_eq!(add_fault(&error), fault, "{error:?}");
    }
}

/// A store failure of the real library is made in `tests/chat_backend.rs`: a
/// damaged store, whose contact list cannot be read either. The crypto and the
/// core failure have no test, because the client cannot make those errors.
#[test]
fn an_add_refused_before_the_account_is_accepted_stored_no_contact() {
    for error in [
        HandleError::Closed,
        HandleError::MessageRequestDamaged,
        transport(TransportError::UnexpectedResponse),
        HandleError::Sdk(SdkError::IntroNodeLacksKeys),
        HandleError::Sdk(SdkError::OwnListAsContactList),
        HandleError::Sdk(SdkError::OwnDeviceRemoved),
        HandleError::Sdk(SdkError::ChangedIdentityNotAccepted),
        HandleError::Sdk(SdkError::HistoryWrite(HistoryWriteError::ProfileFull)),
        HandleError::Sdk(SdkError::NoNodeAddress),
    ] {
        assert!(!may_be_kept(&error), "{error:?}");
    }
}

#[test]
fn a_typed_number_longer_than_any_safety_number_is_a_mismatch() {
    assert_eq!(
        typed_number_fault(TypedSafetyNumberError::TooLong),
        NumberFault::Mismatch
    );
}

#[test]
fn every_refused_comparison_has_its_number_fault() {
    let rows = [
        (TrustError::NumberMismatch, NumberFault::Mismatch),
        (TrustError::NotAContact, NumberFault::NotAContact),
        (TrustError::Retry, NumberFault::Retry),
        (TrustError::NotChanged, NumberFault::NotChanged),
        (TrustError::ReconfirmRequired, NumberFault::Unclassified),
    ];
    for (error, fault) in rows {
        assert_eq!(number_fault(&HandleError::Trust(error)), fault);
    }
    assert_eq!(number_fault(&HandleError::Busy), NumberFault::Unclassified);
}

#[test]
fn a_trust_with_no_record_reads_as_not_verified() {
    assert_eq!(trust_read(ContactTrust::default()), Trust::NotVerified);
}

mod talk {
    //! The rows of the send and of the page of the history.

    use pigeon_sdk::error::{SdkError, TransportError};
    use pigeon_sdk::handle::OutgoingTextError;
    use pigeon_sdk::profile::HistoryWriteError;
    use pigeon_sdk::{HandleError, OutboxCap};

    use super::super::{
        NotDone, delete_unsent_fault, history_fault, not_kept, not_sent, outgoing_fault,
        send_fault, store_fault,
    };
    use super::{cause, transport, words};
    use crate::model::shell::strings::chat::send_fault as send_words;
    use crate::port::chat::{DeleteUnsentFault, HistoryFault, SendFault, StoreFault};

    #[test]
    fn a_text_that_was_not_stored_or_not_deleted_says_why() {
        use pigeon_sdk::error::{NotKept, UnsentRefused};
        let full = HandleError::Sdk(SdkError::OutboxFull(OutboxCap::Account));
        assert_eq!(store_fault(&full), StoreFault::Full);
        assert_eq!(delete_unsent_fault(&full), DeleteUnsentFault::Failed);
        for why in [
            UnsentRefused::NotThere,
            UnsentRefused::OtherAccount,
            UnsentRefused::AlreadyStored,
        ] {
            let error = HandleError::Sdk(why.into());
            assert_eq!(store_fault(&error), StoreFault::NotThere, "{why:?}");
            assert_eq!(send_fault(&error), SendFault::NotThere, "{why:?}");
            let deleted = delete_unsent_fault(&error);
            assert_eq!(deleted, DeleteUnsentFault::NotThere, "{why:?}");
        }
        for (error, fault) in [
            (HandleError::Busy, SendFault::Busy),
            (HandleError::Closed, SendFault::Closed),
            (
                HandleError::Sdk(SdkError::OwnDeviceRemoved),
                SendFault::DeviceRemoved,
            ),
            (
                HandleError::Sdk(NotKept::NotAccepted.into()),
                SendFault::Unclassified,
            ),
        ] {
            assert_eq!(store_fault(&error), StoreFault::Refused(fault), "{error:?}");
            let deleted = delete_unsent_fault(&error);
            assert_eq!(deleted, DeleteUnsentFault::Failed, "{error:?}");
        }
    }

    #[test]
    fn a_send_a_node_failed_never_says_whose_node_it_is() {
        // A send asks the node of the contact too, and its error names no owner.
        let unreachable = [
            "Not sent. A node that this message needs cannot be reached. Try again.",
            "No enviado. No se puede llegar a un nodo que este mensaje necesita. Inténtalo de nuevo.",
        ];
        let refused = [
            "Not sent. A node did not give the answer that this message needs. Try again later.",
            "No enviado. Un nodo no dio la respuesta que este mensaje necesita. Inténtalo de nuevo más tarde.",
        ];
        let rows = [
            (TransportError::connect(cause()), unreachable),
            (TransportError::request(cause()), unreachable),
            (TransportError::TimedOut, unreachable),
            (TransportError::UnexpectedResponse, refused),
        ];
        for (error, said) in rows {
            let error = transport(error);
            assert_eq!(words(send_words(send_fault(&error))), said, "{error:?}");
        }
    }

    #[test]
    fn every_refusal_of_a_send_has_its_fault() {
        for (error, fault) in [
            (HandleError::Closed, SendFault::Closed),
            (HandleError::ActorPanicked, SendFault::Closed),
            (HandleError::Busy, SendFault::Busy),
            (transport(TransportError::TimedOut), SendFault::Unreachable),
            (
                transport(TransportError::connect(cause())),
                SendFault::Unreachable,
            ),
            (
                transport(TransportError::UnexpectedResponse),
                SendFault::Refused,
            ),
            (
                transport(TransportError::InvalidAddress),
                SendFault::Unclassified,
            ),
            (
                HandleError::Sdk(SdkError::OwnDeviceRemoved),
                SendFault::DeviceRemoved,
            ),
            (
                HandleError::Sdk(SdkError::VerifiedIdentityChanged),
                SendFault::Paused,
            ),
            // A first send to a person who was never accepted here: the same
            // pause, and the same comparison.
            (
                HandleError::Sdk(SdkError::ChangedIdentityNotAccepted),
                SendFault::Paused,
            ),
            (
                HandleError::Sdk(SdkError::OwnListAsContactList),
                SendFault::OwnAccount,
            ),
            (
                HandleError::Sdk(SdkError::OutboxFull(OutboxCap::Account)),
                SendFault::OutboxFull,
            ),
            (
                HandleError::Sdk(SdkError::IntroNodeLacksKeys),
                SendFault::RecordsDidNotCheck,
            ),
            (
                HandleError::Sdk(SdkError::HistoryWrite(HistoryWriteError::ConversationFull)),
                SendFault::ConversationFull,
            ),
            (
                HandleError::Sdk(SdkError::HistoryWrite(HistoryWriteError::ProfileFull)),
                SendFault::HistoryFull,
            ),
            (
                HandleError::Sdk(SdkError::HistoryWrite(HistoryWriteError::Damaged)),
                SendFault::NotSaved,
            ),
            (
                HandleError::Sdk(SdkError::HistoryWrite(HistoryWriteError::Unavailable)),
                SendFault::NotSaved,
            ),
            (
                HandleError::Sdk(SdkError::NothingReceived),
                SendFault::Unclassified,
            ),
        ] {
            assert_eq!(send_fault(&error), fault, "{error:?}");
        }
    }

    /// The arm of a store that failed has no row of its own: the client cannot make
    /// that error.
    #[test]
    fn every_refusal_of_a_text_that_was_to_wait_has_its_fault() {
        use pigeon_sdk::error::{NotKept, UnsentRefused};
        let history = |error| SdkError::HistoryWrite(error);
        for (error, fault) in [
            (SdkError::OwnDeviceRemoved, SendFault::DeviceRemoved),
            (NotKept::NoInbox.into(), SendFault::NoInbox),
            (NotKept::NotAccepted.into(), SendFault::NotAccepted),
            (NotKept::IdentityChanged.into(), SendFault::KeysChanged),
            (SdkError::VerifiedIdentityChanged, SendFault::Paused),
            (SdkError::ProfileNotAContact, SendFault::NotAContact),
            (SdkError::NoActiveDevice, SendFault::NoDevice),
            (
                history(HistoryWriteError::ConversationFull),
                SendFault::ConversationFull,
            ),
            // The library says that the profile is full, the client the history.
            (
                history(HistoryWriteError::ProfileFull),
                SendFault::HistoryFull,
            ),
            // After a send these two do not say whether a copy went out.
            (history(HistoryWriteError::Damaged), SendFault::StoreFailed),
            (
                history(HistoryWriteError::Unavailable),
                SendFault::StoreFailed,
            ),
            (
                SdkError::OutboxFull(OutboxCap::Device),
                SendFault::OutboxFull,
            ),
            (
                SdkError::OutboxFull(OutboxCap::Account),
                SendFault::OutboxFull,
            ),
            (
                SdkError::OutboxFull(OutboxCap::Total),
                SendFault::OutboxFull,
            ),
            (
                SdkError::OutboxFull(OutboxCap::Bytes),
                SendFault::OutboxFull,
            ),
            (UnsentRefused::NotThere.into(), SendFault::NotThere),
            (UnsentRefused::OtherAccount.into(), SendFault::NotThere),
            (UnsentRefused::AlreadyStored.into(), SendFault::NotThere),
            // The wildcard: nothing was kept, in general words.
            (SdkError::NothingReceived, SendFault::Unclassified),
        ] {
            let error = HandleError::Sdk(error);
            assert_eq!(not_kept(&error), NotDone::Ended(fault), "{error:?}");
        }
        for (error, fault) in [
            (HandleError::Closed, SendFault::Closed),
            (HandleError::ActorPanicked, SendFault::Closed),
            (HandleError::Busy, SendFault::Busy),
            (HandleError::UnknownReceiver, SendFault::Unclassified),
        ] {
            assert_eq!(not_kept(&error), NotDone::Ended(fault), "{error:?}");
        }
        assert!(SendFault::Unclassified.nothing_went_out());
    }

    #[test]
    fn one_error_of_each_call_names_the_other_call_and_no_more() {
        assert_eq!(not_kept(&HandleError::ReceiverExists), NotDone::OtherCall);
        assert_eq!(not_sent(&HandleError::UnknownReceiver), NotDone::OtherCall);
        for error in [
            HandleError::ReceiverExists,
            HandleError::Closed,
            HandleError::Busy,
            transport(TransportError::TimedOut),
            HandleError::Sdk(SdkError::NothingReceived),
        ] {
            let ended = NotDone::Ended(send_fault(&error));
            assert_eq!(not_sent(&error), ended, "{error:?}");
        }
    }

    #[test]
    fn every_cap_of_the_outbox_says_what_fills_it() {
        for (cap, fault) in [
            (OutboxCap::Device, SendFault::OutboxFull),
            (OutboxCap::Account, SendFault::OutboxFull),
            (OutboxCap::Total, SendFault::OutboxFull),
            (OutboxCap::Bytes, SendFault::OutboxFull),
            (OutboxCap::AcknowledgementShare, SendFault::OutboxFull),
            (OutboxCap::AwaitingAccount, SendFault::TooManyUnconfirmed),
            (OutboxCap::AwaitingTotal, SendFault::TooManyUnconfirmed),
        ] {
            let error = HandleError::Sdk(SdkError::OutboxFull(cap));
            assert_eq!(send_fault(&error), fault, "{cap:?}");
        }
    }

    #[test]
    fn a_text_the_library_refuses_is_too_long_or_empty() {
        assert_eq!(
            outgoing_fault(OutgoingTextError::TooLong),
            SendFault::TooLong
        );
        assert_eq!(outgoing_fault(OutgoingTextError::Empty), SendFault::Empty);
    }

    #[test]
    fn the_largest_message_of_the_port_is_the_largest_the_library_sends() {
        use crate::port::chat::MAX_MESSAGE_BYTES;
        use pigeon_sdk::OutgoingText;
        assert!(OutgoingText::new(vec![b'a'; MAX_MESSAGE_BYTES]).is_ok());
        assert!(matches!(
            OutgoingText::new(vec![b'a'; MAX_MESSAGE_BYTES + 1]),
            Err(OutgoingTextError::TooLong)
        ));
    }

    #[test]
    fn a_page_of_the_history_has_its_fault() {
        assert_eq!(history_fault(&HandleError::Closed), HistoryFault::Closed);
        assert_eq!(
            history_fault(&HandleError::HistoryDamaged),
            HistoryFault::Damaged
        );
        assert_eq!(
            history_fault(&HandleError::Sdk(SdkError::NothingReceived)),
            HistoryFault::Unclassified
        );
    }
}

#[test]
fn every_refusal_of_the_card_reader_has_its_fault() {
    let rows = [
        (ContactCardError::TooLarge, PasteFault::TooLarge),
        (ContactCardError::Truncated, PasteFault::Truncated),
        (ContactCardError::UnknownVersion, PasteFault::UnknownVersion),
        (ContactCardError::InvalidCount, PasteFault::InvalidCount),
        (ContactCardError::TrailingBytes, PasteFault::TrailingBytes),
        (ContactCardError::WrongPrefix, PasteFault::NotACard),
        (ContactCardError::InvalidSymbol, PasteFault::NotACard),
        (ContactCardError::InvalidEncoding, PasteFault::NotACard),
        (ContactCardError::InvalidAddressLength, PasteFault::Unusable),
        (ContactCardError::InvalidAddress, PasteFault::Unusable),
        (ContactCardError::DuplicateNode, PasteFault::Unusable),
    ];
    for (error, fault) in rows {
        assert_eq!(paste_fault(error), fault, "{error:?}");
    }
}

#[test]
fn a_message_that_was_not_stored_names_the_history_that_is_full_and_no_other_cause() {
    for (error, why) in [
        (HistoryWriteError::ConversationFull, NotSavedWhy::ChatFull),
        (HistoryWriteError::ProfileFull, NotSavedWhy::HistoryFull),
        (HistoryWriteError::Damaged, NotSavedWhy::Other),
        (HistoryWriteError::Unavailable, NotSavedWhy::Other),
    ] {
        assert_eq!(not_saved_why(error), why, "{error:?}");
    }
}
