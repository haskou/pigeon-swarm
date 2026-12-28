// SPDX-License-Identifier: AGPL-3.0-only
//! Every variant of the enums the shell draws a text for, in one list each.
//!
//! Each list is also an exhaustive `match` over its enum, written from the
//! same tokens: a new variant that is not in its list does not compile.

use crate::model::shell::Full;
use crate::port::chat::{
    AddFault, CardFault, Delivery, EndedWhy, FindFault, HistoryFault, LinkState, ListFault,
    NameFault, NumberFault, PasteFault, Rest, SendFault, StartFault, StoreFault, Trust,
};
use crate::port::devices::{DeviceNameFault, DevicesFault, RemovalWait};
pub(super) use crate::port::doubles::chat::{ACCEPT_FAULTS, REQUEST_DELETE_FAULTS};
use crate::port::doubles::every_variant;
use crate::port::profile::ProfileFault;
use crate::port::space::{ClearFault, KeepFault};
use crate::port::username::{NodeFault, Standing};

every_variant!(pub(super) START_FAULTS: StartFault = [
    StartFault::NotOpen,
    StartFault::Unreachable,
    StartFault::Refused,
    StartFault::RegistrationClosed,
    StartFault::DeviceRemoved,
    StartFault::Closed,
    StartFault::Unclassified,
]);

every_variant!(pub(super) LINK_STATES: LinkState = [
    LinkState::Connected,
    LinkState::Partly,
    LinkState::Unreachable,
    LinkState::DeviceRemoved,
    LinkState::Closed,
]);

every_variant!(pub(super) LIST_FAULTS: ListFault = [
    ListFault::Changed,
    ListFault::Store,
    ListFault::Closed,
    ListFault::Unclassified,
]);

every_variant!(pub(super) HISTORY_FAULTS: HistoryFault = [
    HistoryFault::Damaged,
    HistoryFault::Store,
    HistoryFault::Closed,
    HistoryFault::Unclassified,
]);

every_variant!(pub(super) SEND_FAULTS: SendFault = [
    SendFault::Paused,
    SendFault::KeysChanged,
    SendFault::NoInbox,
    SendFault::NotAccepted,
    SendFault::NotAContact,
    SendFault::NoDevice,
    SendFault::StoreFailed,
    SendFault::RecordsDidNotCheck,
    SendFault::OwnAccount,
    SendFault::OutboxFull,
    SendFault::TooManyUnconfirmed,
    SendFault::Unreachable,
    SendFault::Refused,
    SendFault::DeviceRemoved,
    SendFault::NotSent,
    SendFault::ConversationFull,
    SendFault::HistoryFull,
    SendFault::NotSaved,
    SendFault::NotThere,
    SendFault::TooLong,
    SendFault::Empty,
    SendFault::Busy,
    SendFault::Closed,
    SendFault::Unclassified,
]);

/// One of each kind of [`StoreFault`]; the kinds of a refusal are [`SEND_FAULTS`].
pub(super) const STORE_FAULTS: &[StoreFault] = &[
    StoreFault::Full,
    StoreFault::NotWritten,
    StoreFault::NotThere,
    StoreFault::Refused(SendFault::Busy),
];
const _: fn(StoreFault) = |fault| match fault {
    StoreFault::Full | StoreFault::NotWritten | StoreFault::NotThere | StoreFault::Refused(_) => {}
};

every_variant!(pub(super) ENDED_REASONS: EndedWhy = [
    EndedWhy::Expired,
    EndedWhy::AccountSealed,
    EndedWhy::ContactGone,
    EndedWhy::HistoryGone,
]);

every_variant!(pub(super) RESTS: Rest = [Rest::Waiting, Rest::NoAnswer, Rest::Lost, Rest::Paused]);

/// Every state of an own message; the reasons of a message given up are
/// in [`ENDED_REASONS`], and what is behind in [`RESTS`].
pub(super) const DELIVERY_STATES: &[Delivery] = &[
    Delivery::Waiting,
    Delivery::Sent,
    Delivery::Partly(RESTS[0]),
    Delivery::Partly(RESTS[1]),
    Delivery::Partly(RESTS[2]),
    Delivery::Partly(RESTS[3]),
    Delivery::Paused,
    Delivery::NoAnswer,
    Delivery::Unconfirmed(None),
    Delivery::NotDelivered,
    Delivery::NotKnown,
];

every_variant!(pub(super) FIND_FAULTS: FindFault = [
    FindFault::Format,
    FindFault::Suffix,
    FindFault::NotComplete,
    FindFault::Unreachable,
    FindFault::Refused,
    FindFault::Closed,
    FindFault::Unclassified,
]);

every_variant!(pub(super) PASTE_FAULTS: PasteFault = [
    PasteFault::NotACard,
    PasteFault::TooLarge,
    PasteFault::Truncated,
    PasteFault::UnknownVersion,
    PasteFault::InvalidCount,
    PasteFault::Unusable,
    PasteFault::TrailingBytes,
    PasteFault::Closed,
]);

every_variant!(pub(super) ADD_FAULTS: AddFault = [
    AddFault::RecordsDidNotCheck,
    AddFault::OwnAccount,
    AddFault::Gone,
    AddFault::AddressNotPublic,
    AddFault::Unreachable,
    AddFault::Refused,
    AddFault::DeviceRemoved,
    AddFault::Store,
    AddFault::NotKnown,
    AddFault::RequestUnreadable,
    AddFault::KeysChanged,
    AddFault::KeysToCompare,
    AddFault::HistoryFull,
    AddFault::Closed,
    AddFault::Unclassified,
]);

every_variant!(pub(super) NUMBER_FAULTS: NumberFault = [
    NumberFault::Mismatch,
    NumberFault::NotAContact,
    NumberFault::Retry,
    NumberFault::NotChanged,
    NumberFault::Closed,
    NumberFault::Unclassified,
]);

every_variant!(pub(super) CARD_FAULTS: CardFault = [
    CardFault::NotOpen,
    CardFault::Unreachable,
    CardFault::KeysNotConfirmed,
    CardFault::Refused,
    CardFault::Closed,
    CardFault::Unclassified,
]);

every_variant!(pub(super) CLEAR_FAULTS: ClearFault = [
    ClearFault::NotAContact,
    ClearFault::Damaged,
    ClearFault::Store,
    ClearFault::Closed,
    ClearFault::Unclassified,
]);

every_variant!(pub(super) KEEP_FAULTS: KeepFault = [
    KeepFault::Store,
    KeepFault::Closed,
    KeepFault::Unclassified,
]);

every_variant!(pub(super) DEVICES_FAULTS: DevicesFault = [
    DevicesFault::Store,
    DevicesFault::Closed,
    DevicesFault::Unclassified,
]);

every_variant!(pub(super) NAME_FAULTS: NameFault = [
    NameFault::Empty,
    NameFault::TooLong,
    NameFault::ControlCharacter,
    NameFault::Unclassified,
]);

/// One of each kind of [`DeviceNameFault`]; the kinds of a refused text are
/// [`NAME_FAULTS`].
pub(super) const DEVICE_NAME_FAULTS: &[DeviceNameFault] = &[
    DeviceNameFault::Text(NAME_FAULTS[0]),
    DeviceNameFault::Text(NAME_FAULTS[1]),
    DeviceNameFault::Text(NAME_FAULTS[2]),
    DeviceNameFault::Text(NAME_FAULTS[3]),
    DeviceNameFault::NotListed,
    DeviceNameFault::Store,
    DeviceNameFault::Closed,
    DeviceNameFault::Unclassified,
];
const _: fn(DeviceNameFault) = |fault| match fault {
    DeviceNameFault::Text(_)
    | DeviceNameFault::NotListed
    | DeviceNameFault::Store
    | DeviceNameFault::Closed
    | DeviceNameFault::Unclassified => {}
};

every_variant!(pub(super) REMOVAL_WAITS: RemovalWait = [
    RemovalWait::Refused,
    RemovalWait::LocalFailure,
    RemovalWait::NoAnswer,
    RemovalWait::ContactsNotTold,
]);

every_variant!(pub(super) PROFILE_FAULTS: ProfileFault = [
    ProfileFault::Refused,
    ProfileFault::Stale,
    ProfileFault::Unreachable,
    ProfileFault::NodeRefused,
    ProfileFault::DeviceRemoved,
    ProfileFault::Store,
    ProfileFault::Closed,
    ProfileFault::Busy,
    ProfileFault::Unclassified,
]);

every_variant!(pub(super) NODE_FAULTS: NodeFault = [
    NodeFault::NewerHeld,
    NodeFault::TimeRefused,
    NodeFault::NotAdmitted,
    NodeFault::NameKept,
    NodeFault::NotAccepted,
    NodeFault::AccountCap,
    NodeFault::NodeLimit,
    NodeFault::NetworkFull,
    NodeFault::KeyFull,
]);

every_variant!(pub(super) STANDINGS: Standing = [
    Standing::Confirmed,
    Standing::Waiting,
    Standing::Renewing,
    Standing::RenewalRefused,
]);

every_variant!(pub(super) FULLS: Full = [Full::Chat, Full::Device, Full::Accept]);

every_variant!(pub(super) TRUSTS: Trust = [
    Trust::Verified,
    Trust::NotVerified,
    Trust::KeysChangedVerified,
    Trust::KeysChangedNotVerified,
]);

#[test]
fn every_list_has_each_variant_once() {
    // The `match` of each list is its compile-time half; this is the other:
    // no variant is named twice, so the list has as many entries as the enum.
    fn distinct<T: std::fmt::Debug>(list: &[T]) {
        let mut seen: Vec<String> = Vec::new();
        for variant in list {
            let name = format!("{variant:?}");
            assert!(!seen.contains(&name), "{name} is in a list twice");
            seen.push(name);
        }
    }
    distinct(START_FAULTS);
    distinct(LINK_STATES);
    distinct(LIST_FAULTS);
    distinct(HISTORY_FAULTS);
    distinct(SEND_FAULTS);
    distinct(STORE_FAULTS);
    distinct(ENDED_REASONS);
    distinct(RESTS);
    distinct(DELIVERY_STATES);
    distinct(FIND_FAULTS);
    distinct(PASTE_FAULTS);
    distinct(ADD_FAULTS);
    distinct(NUMBER_FAULTS);
    distinct(CARD_FAULTS);
    distinct(DEVICES_FAULTS);
    distinct(NAME_FAULTS);
    distinct(DEVICE_NAME_FAULTS);
    distinct(REMOVAL_WAITS);
    distinct(PROFILE_FAULTS);
    distinct(NODE_FAULTS);
    distinct(STANDINGS);
    distinct(ACCEPT_FAULTS);
    distinct(REQUEST_DELETE_FAULTS);
    distinct(TRUSTS);
}
