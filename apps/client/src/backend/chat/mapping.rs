// SPDX-License-Identifier: AGPL-3.0-only
//! From a value of the account library to a typed state of the chat port. One
//! function per call.
//!
//! As in the mapping of the first run: the error types of the library are
//! open (`non_exhaustive`), so each function ends in one wildcard arm that
//! gives the one generic state of its call; a state is picked by variant only,
//! and no text of an error is read.

use pigeon_sdk::handle::{
    FullHandleError, OutgoingTextError, PublicationState, TypedSafetyNumberError,
};
use pigeon_sdk::messenger::Delivery as Took;
use pigeon_sdk::profile::{HistoryWriteError, username::UsernameError};
use pigeon_sdk::{
    ContactCardError, ContactTrust, ContactTrustState, DeliveryState, DroppedReason, FailedReason,
    HandleError,
    error::{SdkError, TransportError, TrustError},
};

use super::super::mapping::{Reach, reach};
use crate::port::chat::{
    AddFault, CardFault, Delivery, FindFault, Findable, HistoryFault, ListFault, NotDeliveredWhy,
    NumberFault, PasteFault, SendFault, StartFault, Trust,
};

/// Why the inbox did not open.
pub(super) const fn start_fault(error: &HandleError) -> StartFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => StartFault::Closed,
        HandleError::Sdk(SdkError::Transport(transport)) => match reach(transport) {
            Reach::Unreachable => StartFault::Unreachable,
            Reach::Refused => StartFault::Refused,
            Reach::AddressRefused => StartFault::Unclassified,
        },
        HandleError::Sdk(SdkError::RegistrationRefused) => StartFault::Refused,
        HandleError::Sdk(SdkError::OwnDeviceRemoved) => StartFault::DeviceRemoved,
        _ => StartFault::Unclassified,
    }
}

/// Why the contacts were not read.
pub(super) const fn list_fault(error: &HandleError) -> ListFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => ListFault::Closed,
        HandleError::ContactListChanged => ListFault::Changed,
        HandleError::Sdk(SdkError::Store(_)) => ListFault::Store,
        _ => ListFault::Unclassified,
    }
}

/// The trust a row of the contact list shows, or `None` for a contact whose
/// keys changed: the list does not say whether it was verified, which decides
/// whether sending is paused, so the trust of that contact is read for it.
pub(super) const fn listed_trust(state: ContactTrustState) -> Option<Trust> {
    match state {
        ContactTrustState::Verified => Some(Trust::Verified),
        ContactTrustState::NotVerified => Some(Trust::NotVerified),
        ContactTrustState::KeysChanged => None,
    }
}

/// The trust of a listed contact: the one the library read, or for a contact
/// whose trust could not be read, changed keys counted as verified, so sending
/// to it stays paused: the safe side.
pub(super) const fn trust(read: Option<ContactTrust>) -> Trust {
    match read {
        Some(read) => trust_read(read),
        None => Trust::KeysChangedVerified,
    }
}

/// The trust the account library read for a contact: verified, changed, both
/// or neither.
pub(super) const fn trust_read(read: ContactTrust) -> Trust {
    match (read.verified(), read.changed()) {
        (true, false) => Trust::Verified,
        (false, false) => Trust::NotVerified,
        (true, true) => Trust::KeysChangedVerified,
        (false, true) => Trust::KeysChangedNotVerified,
    }
}

/// Why the own contact card was not made.
pub(super) const fn card_fault(error: &HandleError) -> CardFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => CardFault::Closed,
        HandleError::Sdk(SdkError::Transport(transport)) => match reach(transport) {
            Reach::Unreachable => CardFault::Unreachable,
            Reach::Refused => CardFault::Refused,
            Reach::AddressRefused => CardFault::Unclassified,
        },
        HandleError::Sdk(SdkError::IntroNodeLacksKeys) => CardFault::Refused,
        _ => CardFault::Unclassified,
    }
}

/// Why the account library did not read a pasted text as a contact card. The
/// three refusals of the text form (prefix, symbol, canonical encoding) are
/// text that is no card; the address faults (`InvalidAddressLength`,
/// `InvalidAddress`, `DuplicateNode`) and any variant the library adds are an
/// address that cannot be used.
pub(super) const fn paste_fault(error: ContactCardError) -> PasteFault {
    match error {
        ContactCardError::TooLarge => PasteFault::TooLarge,
        ContactCardError::Truncated => PasteFault::Truncated,
        ContactCardError::UnknownVersion => PasteFault::UnknownVersion,
        ContactCardError::InvalidCount => PasteFault::InvalidCount,
        ContactCardError::TrailingBytes => PasteFault::TrailingBytes,
        ContactCardError::WrongPrefix
        | ContactCardError::InvalidSymbol
        | ContactCardError::InvalidEncoding => PasteFault::NotACard,
        _ => PasteFault::Unusable,
    }
}

/// Why a search by username or by full username gave no list. A fault after
/// the `#` is told apart, so the person looks at that part; any other text
/// that is no username is a fault of its format.
pub(super) const fn find_fault(error: &HandleError) -> FindFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => FindFault::Closed,
        HandleError::UsernameName(_) => FindFault::Format,
        HandleError::FullHandle(refused) => full_username_fault(*refused),
        HandleError::Busy => FindFault::NotComplete,
        HandleError::Username(UsernameError::Transport(transport))
        | HandleError::Sdk(SdkError::Transport(transport)) => find_reach(transport),
        _ => FindFault::Unclassified,
    }
}

/// Why a text is no full username. The library closes this list of reasons, so
/// each is named here and a new one does not compile until it has its fault.
const fn full_username_fault(refused: FullHandleError) -> FindFault {
    match refused {
        FullHandleError::BadTag | FullHandleError::SeveralSeparators => FindFault::Suffix,
        FullHandleError::TooLong | FullHandleError::MissingTag | FullHandleError::Name(_) => {
            FindFault::Format
        }
    }
}

/// A search whose request to the node failed.
const fn find_reach(transport: &TransportError) -> FindFault {
    match reach(transport) {
        Reach::Unreachable => FindFault::Unreachable,
        Reach::Refused => FindFault::Refused,
        Reach::AddressRefused => FindFault::Unclassified,
    }
}

/// Why a contact was not added.
pub(super) const fn add_fault(error: &HandleError) -> AddFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => AddFault::Closed,
        HandleError::Sdk(SdkError::Transport(transport)) => match reach(transport) {
            Reach::Unreachable => AddFault::Unreachable,
            Reach::Refused => AddFault::Refused,
            Reach::AddressRefused => AddFault::Unclassified,
        },
        HandleError::Sdk(
            SdkError::PeerRecord(_)
            | SdkError::PeerEquivocation { .. }
            | SdkError::IntroNodeLacksKeys,
        ) => AddFault::RecordsDidNotCheck,
        HandleError::Sdk(SdkError::OwnListAsContactList) => AddFault::OwnAccount,
        HandleError::Sdk(SdkError::OwnDeviceRemoved) => AddFault::DeviceRemoved,
        HandleError::Sdk(SdkError::Store(_)) => AddFault::Store,
        _ => AddFault::Unclassified,
    }
}

/// Why a safety number was not computed or not compared.
pub(super) const fn number_fault(error: &HandleError) -> NumberFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => NumberFault::Closed,
        HandleError::Trust(TrustError::NumberMismatch) => NumberFault::Mismatch,
        HandleError::Trust(TrustError::NotAContact) => NumberFault::NotAContact,
        HandleError::Trust(TrustError::Retry) => NumberFault::Retry,
        HandleError::Trust(TrustError::NotChanged) => NumberFault::NotChanged,
        _ => NumberFault::Unclassified,
    }
}

/// Why a typed number could not be handed to the library: one longer than any
/// safety number is not the safety number, and nothing changed.
pub(super) const fn typed_number_fault(error: TypedSafetyNumberError) -> NumberFault {
    match error {
        TypedSafetyNumberError::TooLong => NumberFault::Mismatch,
        _ => NumberFault::Unclassified,
    }
}

/// Who can find the person, from the state of the own username.
pub(super) const fn findable(state: Option<PublicationState>) -> Findable {
    match state {
        Some(PublicationState::FullHandleOnly) => Findable::FullUsernameOnly,
        Some(PublicationState::FindableByName) => Findable::ByName,
        Some(PublicationState::NotPublished) | None => Findable::NotPublished,
    }
}

/// What the inbox loop does after a read that gave no message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InboxError {
    /// Nothing came in the window: the link is fine.
    Idle,
    /// The node did not answer: pause, then read again.
    Unreachable,
    /// The account removed this device: stop.
    DeviceRemoved,
    /// The queue of the owner thread is full: a short pause.
    Busy,
    /// The library does not know the receiver: open the inbox once more.
    UnknownReceiver,
    /// The account is closed: stop.
    Closed,
    /// Anything else: pause, then read again.
    Other,
}

/// The step of the loop for an error of a read of the inbox.
pub(super) const fn inbox_error(error: &HandleError) -> InboxError {
    match error {
        HandleError::Sdk(SdkError::NothingReceived) => InboxError::Idle,
        HandleError::Sdk(SdkError::Transport(_)) => InboxError::Unreachable,
        HandleError::Sdk(SdkError::OwnDeviceRemoved) => InboxError::DeviceRemoved,
        HandleError::Busy => InboxError::Busy,
        HandleError::UnknownReceiver => InboxError::UnknownReceiver,
        HandleError::Closed | HandleError::ActorPanicked => InboxError::Closed,
        _ => InboxError::Other,
    }
}

/// The fault of a send that the library refused. Nothing went out.
pub(super) const fn send_fault(error: &HandleError) -> SendFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => SendFault::Closed,
        HandleError::Busy => SendFault::Busy,
        HandleError::Sdk(SdkError::Transport(transport)) => match reach(transport) {
            Reach::Unreachable => SendFault::Unreachable,
            Reach::Refused => SendFault::Refused,
            Reach::AddressRefused => SendFault::Unclassified,
        },
        HandleError::Sdk(SdkError::RegistrationRefused) => SendFault::Refused,
        HandleError::Sdk(SdkError::OwnDeviceRemoved) => SendFault::DeviceRemoved,
        HandleError::Sdk(SdkError::VerifiedIdentityChanged) => SendFault::Paused,
        HandleError::Sdk(
            SdkError::PeerRecord(_)
            | SdkError::PeerEquivocation { .. }
            | SdkError::PeerBundle(_)
            | SdkError::IntroNodeLacksKeys,
        ) => SendFault::RecordsDidNotCheck,
        HandleError::Sdk(SdkError::OwnListAsContactList) => SendFault::OwnAccount,
        HandleError::Sdk(SdkError::OutboxFull(_)) => SendFault::OutboxFull,
        // A text over a bound of the history is refused before any node is
        // asked: nothing was sealed or sent.
        HandleError::Sdk(SdkError::HistoryWrite(HistoryWriteError::ConversationFull)) => {
            SendFault::ConversationFull
        }
        HandleError::Sdk(SdkError::HistoryWrite(HistoryWriteError::ProfileFull)) => {
            SendFault::HistoryFull
        }
        // Any other write failure may come after an earlier copy of the
        // same send was committed.
        HandleError::Sdk(SdkError::HistoryWrite(_)) => SendFault::NotSaved,
        _ => SendFault::Unclassified,
    }
}

/// The fault of a text the library refused before a send. A text of the
/// client is a `String`, so it is always UTF-8.
pub(super) const fn outgoing_fault(error: OutgoingTextError) -> SendFault {
    match error {
        OutgoingTextError::TooLong => SendFault::TooLong,
        OutgoingTextError::Empty => SendFault::Empty,
        _ => SendFault::Unclassified,
    }
}

/// The fault of a page of the history. A cursor out of range is read again
/// by the call itself.
pub(super) const fn history_fault(error: &HandleError) -> HistoryFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => HistoryFault::Closed,
        HandleError::HistoryDamaged => HistoryFault::Damaged,
        HandleError::Sdk(SdkError::Store(_)) => HistoryFault::Store,
        _ => HistoryFault::Unclassified,
    }
}

/// The state of a send from what each device of the contact got: sent when
/// a node took a copy for any device, waiting when a copy is queued, else
/// not delivered.
pub(super) fn fold_report(devices: &[Took]) -> Delivery {
    if devices
        .iter()
        .any(|took| matches!(took, Took::Put | Took::Intro))
    {
        Delivery::Sent
    } else if devices.iter().any(|took| matches!(took, Took::Queued)) {
        Delivery::Waiting
    } else {
        Delivery::NotDelivered(NotDeliveredWhy::Unreachable)
    }
}

/// What one queued copy says about its send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Copy {
    /// The copy is in this state and may still change: it waits for a node,
    /// or a node took it and the contact has not confirmed it.
    Open(Delivery),
    /// The copy ended in this state and never changes again.
    Final(Delivery),
    /// No record of it: it was pruned.
    Unknown,
    /// Its record could not be read now.
    Unread,
}

/// What the state of one copy says. A copy that waits for its keys is queued
/// for the person. A copy that the contact opened, or that a node took and a
/// contact who has not answered the request has not opened, is sent: neither
/// is lost. A copy a node took stays open until the contact confirms it or the
/// library ends it.
pub(super) const fn copy_of(state: Option<DeliveryState>) -> Copy {
    let why = match state {
        None => return Copy::Unknown,
        Some(DeliveryState::Pending | DeliveryState::Queued) => {
            return Copy::Open(Delivery::Waiting);
        }
        Some(DeliveryState::Sent) => return Copy::Open(Delivery::Sent),
        Some(DeliveryState::Acknowledged | DeliveryState::Failed(FailedReason::Unanswered)) => {
            return Copy::Final(Delivery::Sent);
        }
        Some(DeliveryState::Failed(FailedReason::Expired)) => NotDeliveredWhy::Expired,
        Some(DeliveryState::Failed(FailedReason::Unreachable)) => NotDeliveredWhy::Unreachable,
        Some(DeliveryState::Failed(FailedReason::Unacknowledged)) => {
            NotDeliveredWhy::Unacknowledged
        }
        Some(DeliveryState::Dropped(DroppedReason::Revoked)) => NotDeliveredWhy::Revoked,
        Some(DeliveryState::Dropped(DroppedReason::AccountSealed)) => {
            NotDeliveredWhy::AccountSealed
        }
        Some(DeliveryState::Dropped(DroppedReason::DeviceNotActive)) => {
            NotDeliveredWhy::DeviceNotActive
        }
        Some(DeliveryState::Dropped(DroppedReason::ContactGone)) => NotDeliveredWhy::ContactGone,
        Some(DeliveryState::Dropped(DroppedReason::HistoryGone)) => NotDeliveredWhy::HistoryGone,
    };
    Copy::Final(Delivery::NotDelivered(why))
}

/// `true` when no copy of a send can change any more: each is final or has no
/// record. A copy that could not be read keeps the send followed.
pub(super) fn settled(copies: &[Copy]) -> bool {
    copies
        .iter()
        .all(|copy| matches!(copy, Copy::Final(_) | Copy::Unknown))
}

/// The state of a send from its copies: sent when any copy went out,
/// waiting when any is queued, else the first reason it will not go out;
/// copies with no record keep `last`, the state shown last.
pub(super) fn fold_copies(copies: &[Copy], last: Delivery) -> Delivery {
    let known: Vec<Delivery> = copies
        .iter()
        .filter_map(|copy| match copy {
            Copy::Open(state) | Copy::Final(state) => Some(*state),
            Copy::Unknown | Copy::Unread => None,
        })
        .collect();
    if known.contains(&Delivery::Sent) {
        return Delivery::Sent;
    }
    if known.contains(&Delivery::Waiting) {
        return Delivery::Waiting;
    }
    if let Some(first) = known.first() {
        return *first;
    }
    last
}

#[cfg(test)]
mod tests;
