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
use pigeon_sdk::node_address::ConnectFailure;
use pigeon_sdk::profile::{HistoryWriteError, username::UsernameError};
use pigeon_sdk::{
    ContactCardError, ContactTrust, ContactTrustState, HandleError, KeptNodesChange, OutboxCap,
    error::{NotKept, SdkError, TransportError, TrustError},
};

use super::super::mapping::{Reach, reach};
use crate::port::chat::{
    AddFault, CardFault, DeleteUnsentFault, FindFault, Findable, HistoryFault, ListFault,
    NodesChange, NotSavedWhy, NumberFault, PasteFault, SendFault, ShownFault, StartFault,
    StoreFault, Trust,
};

/// Why the inbox did not open.
pub(super) const fn start_fault(error: &HandleError) -> StartFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => StartFault::Closed,
        HandleError::Sdk(SdkError::Transport(transport)) => start_reach(transport),
        HandleError::Sdk(SdkError::RegistrationRefused) => StartFault::Refused,
        HandleError::Sdk(SdkError::RegistrationClosed) => StartFault::RegistrationClosed,
        HandleError::Sdk(SdkError::OwnDeviceRemoved) => StartFault::DeviceRemoved,
        _ => StartFault::Unclassified,
    }
}

/// Why the own node was not reached for the open.
pub(super) const fn start_reach(transport: &TransportError) -> StartFault {
    match reach(transport) {
        Reach::Unreachable => StartFault::Unreachable,
        Reach::Refused => StartFault::Refused,
        Reach::AddressRefused => StartFault::Unclassified,
    }
}

/// Why an accept and a message sent again have no inbox to go out of: what the last
/// open came to, `open`. With none, the account is still being opened. An account that is
/// not open any more answers as a runtime that holds none does.
pub(super) const fn no_inbox_fault(open: Option<StartFault>) -> SendFault {
    match open {
        None | Some(StartFault::Unreachable) => SendFault::Unreachable,
        Some(StartFault::Refused | StartFault::RegistrationClosed) => SendFault::Refused,
        Some(StartFault::DeviceRemoved) => SendFault::DeviceRemoved,
        Some(StartFault::NotOpen | StartFault::Closed) => SendFault::Closed,
        Some(StartFault::Unclassified) => SendFault::Unclassified,
    }
}

/// What an add changed of the nodes a contact is looked for through, for a
/// contact the person `had` before. The first nodes of a new contact change
/// nothing; the first ones of a contact held with none do. Only an add by
/// username removes the nodes of a card. A change this client does not know is
/// told as one of a card: no change goes unsaid.
pub(super) const fn nodes_changed(change: KeptNodesChange, had: bool) -> NodesChange {
    match change {
        KeptNodesChange::None | KeptNodesChange::Unchanged => NodesChange::None,
        KeptNodesChange::Stored if !had => NodesChange::None,
        KeptNodesChange::Removed => NodesChange::OwnNode,
        _ => NodesChange::Card,
    }
}

/// Why the contacts, the chats or the message requests were not read.
pub(super) const fn list_fault(error: &HandleError) -> ListFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => ListFault::Closed,
        HandleError::ContactListChanged
        | HandleError::ConversationListChanged
        | HandleError::MessageRequestsChanged => ListFault::Changed,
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
        HandleError::Sdk(SdkError::IntroNodeLacksKeys) => CardFault::KeysNotConfirmed,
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

/// Why the contact of a card was not added, from the error of the call that asks
/// the node the card names: as [`add_fault`], but a destination the app refused
/// to dial is told apart. Only the add of a card may use it: any other add asks
/// the own node, and there these words would be false.
pub(super) fn add_card_fault(error: &HandleError) -> AddFault {
    match error {
        HandleError::Sdk(SdkError::Transport(transport))
            if ConnectFailure::of(transport) == Some(ConnectFailure::DestinationRefused) =>
        {
            AddFault::AddressNotPublic
        }
        _ => add_fault(error),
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
        HandleError::Sdk(SdkError::ChangedIdentityNotAccepted) => AddFault::KeysChanged,
        HandleError::MessageRequestDamaged => AddFault::RequestUnreadable,
        HandleError::Sdk(SdkError::HistoryWrite(
            HistoryWriteError::ConversationFull | HistoryWriteError::ProfileFull,
        )) => AddFault::HistoryFull,
        _ => AddFault::Unclassified,
    }
}

/// Whether the library can have stored the contact of an add that failed with
/// `error`: it accepts the account first, and derives the safety number and
/// reads the trust after it.
pub(super) const fn may_be_kept(error: &HandleError) -> bool {
    matches!(
        error,
        HandleError::Sdk(SdkError::Store(_) | SdkError::Crypto(_) | SdkError::Core(_))
    )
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
        HandleError::Closed | HandleError::ActorPanicked => InboxError::Closed,
        _ => InboxError::Other,
    }
}

/// The fault of a send the library gave no report for. Nothing went out, but
/// for an account that closed meanwhile, whose answer was never given, and for
/// a text that could not be written.
pub(super) const fn send_fault(error: &HandleError) -> SendFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => SendFault::Closed,
        HandleError::Busy => SendFault::Busy,
        HandleError::Sdk(error) => unsent_fault(error),
        _ => SendFault::Unclassified,
    }
}

/// [`send_fault`] of an error of the library itself. A send that also made the
/// account a contact says why its text did not go.
const fn unsent_fault(error: &SdkError) -> SendFault {
    match error {
        SdkError::RequestAcceptedNotSent(kept) => unsent_fault(kept.reason()),
        SdkError::Transport(transport) => match reach(transport) {
            Reach::Unreachable => SendFault::Unreachable,
            Reach::Refused => SendFault::Refused,
            Reach::AddressRefused => SendFault::Unclassified,
        },
        SdkError::RegistrationRefused => SendFault::Refused,
        SdkError::OwnDeviceRemoved => SendFault::DeviceRemoved,
        SdkError::VerifiedIdentityChanged | SdkError::ChangedIdentityNotAccepted => {
            SendFault::Paused
        }
        SdkError::PeerRecord(_)
        | SdkError::PeerEquivocation { .. }
        | SdkError::PeerBundle(_)
        | SdkError::IntroNodeLacksKeys => SendFault::RecordsDidNotCheck,
        SdkError::OwnListAsContactList => SendFault::OwnAccount,
        SdkError::OutboxFull(cap) => outbox_fault(*cap),
        // A text over a bound of the history is refused before any node is
        // asked: nothing was sealed or sent.
        SdkError::HistoryWrite(HistoryWriteError::ConversationFull) => SendFault::ConversationFull,
        SdkError::HistoryWrite(HistoryWriteError::ProfileFull) => SendFault::HistoryFull,
        // Any other write failure may come after an earlier copy of the
        // same send was committed.
        SdkError::HistoryWrite(_) => SendFault::NotSaved,
        SdkError::UnsentRefused(_) => SendFault::NotThere,
        _ => SendFault::Unclassified,
    }
}

/// Why one of the two calls that send or keep a text gave no message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotDone {
    /// Nothing was stored, and the other call is the one for this text.
    OtherCall,
    /// What the send comes to.
    Ended(SendFault),
}

impl NotDone {
    /// What the text comes to when no other call is made. A library that named the
    /// other call gave no cause.
    pub(super) const fn fault(self) -> SendFault {
        match self {
            Self::OtherCall => SendFault::Unclassified,
            Self::Ended(fault) => fault,
        }
    }
}

impl From<SendFault> for NotDone {
    fn from(fault: SendFault) -> Self {
        Self::Ended(fault)
    }
}

/// Why the library sent no text from an open inbox. One it does not know any more
/// sends nothing: the text can be kept.
pub(super) const fn not_sent(error: &HandleError) -> NotDone {
    match error {
        HandleError::UnknownReceiver => NotDone::OtherCall,
        _ => NotDone::Ended(send_fault(error)),
    }
}

/// Why the library kept no text while no inbox is open.
///
/// It has rows of its own, not the ones of [`send_fault`]: no node is asked and no
/// copy is made before the text is stored, so an error of the history or of the
/// store proves here that nothing was kept. Only a closed account does not say it.
/// An error this client does not know kept nothing either.
pub(super) const fn not_kept(error: &HandleError) -> NotDone {
    NotDone::Ended(match error {
        HandleError::ReceiverExists => return NotDone::OtherCall,
        HandleError::Closed | HandleError::ActorPanicked => SendFault::Closed,
        HandleError::Busy => SendFault::Busy,
        HandleError::Sdk(SdkError::UnsentRefused(_)) => SendFault::NotThere,
        HandleError::Sdk(SdkError::OwnDeviceRemoved) => SendFault::DeviceRemoved,
        HandleError::Sdk(SdkError::VerifiedIdentityChanged) => SendFault::Paused,
        HandleError::Sdk(SdkError::NotKept(NotKept::IdentityChanged)) => SendFault::KeysChanged,
        HandleError::Sdk(SdkError::NotKept(NotKept::NoInbox)) => SendFault::NoInbox,
        HandleError::Sdk(SdkError::NotKept(NotKept::NotAccepted)) => SendFault::NotAccepted,
        HandleError::Sdk(SdkError::ProfileNotAContact) => SendFault::NotAContact,
        HandleError::Sdk(SdkError::NoActiveDevice) => SendFault::NoDevice,
        HandleError::Sdk(SdkError::OutboxFull(cap)) => outbox_fault(*cap),
        HandleError::Sdk(SdkError::HistoryWrite(HistoryWriteError::ConversationFull)) => {
            SendFault::ConversationFull
        }
        HandleError::Sdk(SdkError::HistoryWrite(HistoryWriteError::ProfileFull)) => {
            SendFault::HistoryFull
        }
        HandleError::Sdk(SdkError::HistoryWrite(_) | SdkError::Store(_)) => SendFault::StoreFailed,
        _ => SendFault::Unclassified,
    })
}

/// Why a text was not written to the profile at the press of Send. Nothing was
/// sent: a cause that a send has too is told as the one of the send.
pub(super) const fn store_fault(error: &HandleError) -> StoreFault {
    match error {
        HandleError::Sdk(SdkError::OutboxFull(_)) => StoreFault::Full,
        HandleError::Sdk(SdkError::Store(_)) => StoreFault::NotWritten,
        HandleError::Sdk(SdkError::UnsentRefused(_)) => StoreFault::NotThere,
        _ => StoreFault::Refused(send_fault(error)),
    }
}

/// Why a message that was not sent was not deleted.
pub(super) const fn delete_unsent_fault(error: &HandleError) -> DeleteUnsentFault {
    match error {
        HandleError::Sdk(SdkError::UnsentRefused(_)) => DeleteUnsentFault::NotThere,
        _ => DeleteUnsentFault::Failed,
    }
}

/// Why a received message was not stored. Only the two bounds of the history are
/// a cause that the person can act on.
pub(super) const fn not_saved_why(error: HistoryWriteError) -> NotSavedWhy {
    match error {
        HistoryWriteError::ConversationFull => NotSavedWhy::ChatFull,
        HistoryWriteError::ProfileFull => NotSavedWhy::HistoryFull,
        _ => NotSavedWhy::Other,
    }
}

/// Which messages fill the outbox: the ones that wait to go out, or the ones
/// that went out and have no confirmation yet.
const fn outbox_fault(cap: OutboxCap) -> SendFault {
    match cap {
        OutboxCap::AwaitingAccount | OutboxCap::AwaitingTotal => SendFault::TooManyUnconfirmed,
        OutboxCap::Device
        | OutboxCap::Account
        | OutboxCap::Total
        | OutboxCap::Bytes
        | OutboxCap::AcknowledgementShare => SendFault::OutboxFull,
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

/// Why a chat was not marked as shown.
pub(super) const fn shown_fault(error: &HandleError) -> ShownFault {
    match error {
        HandleError::HistoryMessageUnknown => ShownFault::UnknownMessage,
        _ => ShownFault::Unclassified,
    }
}

#[cfg(test)]
mod tests;
