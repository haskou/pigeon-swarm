// SPDX-License-Identifier: AGPL-3.0-only
//! The chat mapping, one test per row, built from values a client can make.
//! A store failure and a verified contact trust cannot be built outside the
//! library: those rows are proven by the generic arm and the safe default.

use std::io;

use pigeon_sdk::handle::{
    FullHandleError, HandleNameError, PublicationState, TypedSafetyNumberError,
};
use pigeon_sdk::profile::username::UsernameError;
use pigeon_sdk::{
    ContactCardError, ContactTrust, ContactTrustState, HandleError,
    error::{SdkError, TransportError, TrustError},
};

use super::{
    InboxError, add_fault, card_fault, find_fault, findable, inbox_error, list_fault, listed_trust,
    number_fault, paste_fault, start_fault, trust, trust_read, typed_number_fault,
};
use crate::port::chat::{
    AddFault, CardFault, FindFault, Findable, ListFault, NumberFault, PasteFault, StartFault, Trust,
};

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
fn a_full_queue_and_an_unknown_receiver_have_their_own_step() {
    assert_eq!(inbox_error(&HandleError::Busy), InboxError::Busy);
    assert_eq!(
        inbox_error(&HandleError::UnknownReceiver),
        InboxError::UnknownReceiver
    );
}

#[test]
fn a_list_that_changed_under_a_read_has_its_own_fault() {
    assert_eq!(
        list_fault(&HandleError::ContactListChanged),
        ListFault::Changed
    );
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
    assert_eq!(
        card_fault(&HandleError::Sdk(SdkError::IntroNodeLacksKeys)),
        CardFault::Refused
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
    //! The rows of the send, the page of the history, and the delivery fold.

    use pigeon_sdk::error::{SdkError, TransportError};
    use pigeon_sdk::handle::OutgoingTextError;
    use pigeon_sdk::messenger::Delivery as Took;
    use pigeon_sdk::profile::HistoryWriteError;
    use pigeon_sdk::{DeliveryState, DroppedReason, FailedReason, HandleError, OutboxCap};

    use super::super::{
        Copy, copy_of, fold_copies, fold_report, history_fault, outgoing_fault, send_fault, settled,
    };
    use super::{cause, transport};
    use crate::port::chat::{Delivery, HistoryFault, NotDeliveredWhy, SendFault};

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

    #[test]
    fn a_send_is_sent_when_any_device_took_it() {
        let failed = || Took::Failed(SdkError::NothingReceived);
        assert_eq!(fold_report(&[failed(), Took::Put]), Delivery::Sent);
        assert_eq!(fold_report(&[Took::Queued, Took::Intro]), Delivery::Sent);
        assert_eq!(fold_report(&[failed(), Took::Queued]), Delivery::Waiting);
        assert_eq!(
            fold_report(&[failed()]),
            Delivery::NotDelivered(NotDeliveredWhy::Unreachable)
        );
        assert_eq!(
            fold_report(&[]),
            Delivery::NotDelivered(NotDeliveredWhy::Unreachable)
        );
    }

    #[test]
    fn a_copy_whose_contact_has_not_answered_the_request_is_not_shown_as_lost() {
        assert_eq!(
            copy_of(Some(DeliveryState::Failed(FailedReason::Unanswered))),
            Copy::Final(Delivery::Sent)
        );
    }

    #[test]
    fn every_state_of_a_copy_has_its_delivery() {
        assert_eq!(
            copy_of(Some(DeliveryState::Sent)),
            Copy::Open(Delivery::Sent)
        );
        assert_eq!(
            copy_of(Some(DeliveryState::Queued)),
            Copy::Open(Delivery::Waiting)
        );
        assert_eq!(
            copy_of(Some(DeliveryState::Failed(FailedReason::Expired))),
            Copy::Final(Delivery::NotDelivered(NotDeliveredWhy::Expired))
        );
        assert_eq!(
            copy_of(Some(DeliveryState::Failed(FailedReason::Unreachable))),
            Copy::Final(Delivery::NotDelivered(NotDeliveredWhy::Unreachable))
        );
        assert_eq!(
            copy_of(Some(DeliveryState::Pending)),
            Copy::Open(Delivery::Waiting)
        );
        assert_eq!(
            copy_of(Some(DeliveryState::Acknowledged)),
            Copy::Final(Delivery::Sent)
        );
        assert_eq!(
            copy_of(Some(DeliveryState::Failed(FailedReason::Unacknowledged))),
            Copy::Final(Delivery::NotDelivered(NotDeliveredWhy::Unacknowledged))
        );
        for (reason, why) in [
            (DroppedReason::Revoked, NotDeliveredWhy::Revoked),
            (DroppedReason::AccountSealed, NotDeliveredWhy::AccountSealed),
            (
                DroppedReason::DeviceNotActive,
                NotDeliveredWhy::DeviceNotActive,
            ),
            (DroppedReason::ContactGone, NotDeliveredWhy::ContactGone),
            (DroppedReason::HistoryGone, NotDeliveredWhy::HistoryGone),
        ] {
            assert_eq!(
                copy_of(Some(DeliveryState::Dropped(reason))),
                Copy::Final(Delivery::NotDelivered(why))
            );
        }
        assert_eq!(copy_of(None), Copy::Unknown);
    }

    #[test]
    fn a_send_is_settled_when_no_copy_can_change() {
        let sent = Copy::Final(Delivery::Sent);
        let failed = Copy::Final(Delivery::NotDelivered(NotDeliveredWhy::Expired));
        assert!(settled(&[]));
        assert!(settled(&[sent, failed, Copy::Unknown]));
        // A node took it and nobody confirmed it: it is still followed, so a
        // copy that is never confirmed can end as not delivered.
        assert!(!settled(&[sent, Copy::Open(Delivery::Sent)]));
        assert!(!settled(&[Copy::Open(Delivery::Waiting)]));
        // A record that could not be read now is read again.
        assert!(!settled(&[sent, Copy::Unread]));
    }

    #[test]
    fn the_copies_of_a_send_fold_to_one_state() {
        let failed = Copy::Final(Delivery::NotDelivered(NotDeliveredWhy::Expired));
        let last = Delivery::Waiting;
        assert_eq!(
            fold_copies(&[failed, Copy::Open(Delivery::Sent)], last),
            Delivery::Sent
        );
        assert_eq!(
            fold_copies(&[failed, Copy::Open(Delivery::Waiting)], last),
            Delivery::Waiting
        );
        assert_eq!(
            fold_copies(&[failed], last),
            Delivery::NotDelivered(NotDeliveredWhy::Expired)
        );
        // A copy whose record was pruned keeps the state shown last.
        assert_eq!(
            fold_copies(&[Copy::Unknown], Delivery::Sent),
            Delivery::Sent
        );
        assert_eq!(fold_copies(&[Copy::Unread], Delivery::Sent), Delivery::Sent);
        assert_eq!(fold_copies(&[], last), last);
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
