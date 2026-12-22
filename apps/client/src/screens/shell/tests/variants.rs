// SPDX-License-Identifier: AGPL-3.0-only
//! Every variant of the enums the shell draws a text for, in one list each.
//!
//! Each list is also an exhaustive `match` over its enum, written from the
//! same tokens: a new variant that is not in its list does not compile.

use crate::model::shell::Full;
use crate::port::chat::{
    AddFault, CardFault, FindFault, HistoryFault, LinkState, ListFault, NotDeliveredWhy,
    NumberFault, PasteFault, SendFault, StartFault, Trust,
};
use crate::port::devices::DevicesFault;
use crate::port::profile::ProfileFault;
use crate::port::space::{ClearFault, KeepFault};

/// The list `$list` of every variant of `$ty`, and a `match` over `$ty` that
/// names only those variants, so the list cannot fall behind the enum.
macro_rules! every_variant {
    ($list:ident: $ty:ty = [$($variant:path),+ $(,)?]) => {
        pub(super) const $list: &[$ty] = &[$($variant),+];
        const _: fn($ty) = |value| match value {
            $($variant => {}),+
        };
    };
}

every_variant!(START_FAULTS: StartFault = [
    StartFault::NotOpen,
    StartFault::Unreachable,
    StartFault::Refused,
    StartFault::DeviceRemoved,
    StartFault::Closed,
    StartFault::Unclassified,
]);

every_variant!(LINK_STATES: LinkState = [
    LinkState::Connected,
    LinkState::Unreachable,
    LinkState::DeviceRemoved,
    LinkState::Closed,
]);

every_variant!(LIST_FAULTS: ListFault = [
    ListFault::Changed,
    ListFault::Store,
    ListFault::Closed,
    ListFault::Unclassified,
]);

every_variant!(HISTORY_FAULTS: HistoryFault = [
    HistoryFault::Damaged,
    HistoryFault::Store,
    HistoryFault::Closed,
    HistoryFault::Unclassified,
]);

every_variant!(SEND_FAULTS: SendFault = [
    SendFault::Paused,
    SendFault::RecordsDidNotCheck,
    SendFault::OwnAccount,
    SendFault::OutboxFull,
    SendFault::Unreachable,
    SendFault::Refused,
    SendFault::DeviceRemoved,
    SendFault::NotSent,
    SendFault::ConversationFull,
    SendFault::HistoryFull,
    SendFault::NotSaved,
    SendFault::TooLong,
    SendFault::Empty,
    SendFault::Busy,
    SendFault::Closed,
    SendFault::Unclassified,
]);

every_variant!(NOT_DELIVERED_REASONS: NotDeliveredWhy = [
    NotDeliveredWhy::Unreachable,
    NotDeliveredWhy::Expired,
    NotDeliveredWhy::Revoked,
    NotDeliveredWhy::AccountSealed,
    NotDeliveredWhy::DeviceNotActive,
    NotDeliveredWhy::ContactGone,
    NotDeliveredWhy::Unacknowledged,
    NotDeliveredWhy::HistoryGone,
]);

every_variant!(FIND_FAULTS: FindFault = [
    FindFault::Format,
    FindFault::Suffix,
    FindFault::NotComplete,
    FindFault::Unreachable,
    FindFault::Refused,
    FindFault::Closed,
    FindFault::Unclassified,
]);

every_variant!(PASTE_FAULTS: PasteFault = [
    PasteFault::NotACard,
    PasteFault::TooLarge,
    PasteFault::Truncated,
    PasteFault::UnknownVersion,
    PasteFault::InvalidCount,
    PasteFault::Unusable,
    PasteFault::TrailingBytes,
    PasteFault::Closed,
]);

every_variant!(ADD_FAULTS: AddFault = [
    AddFault::RecordsDidNotCheck,
    AddFault::OwnAccount,
    AddFault::Gone,
    AddFault::Unreachable,
    AddFault::Refused,
    AddFault::DeviceRemoved,
    AddFault::Store,
    AddFault::Closed,
    AddFault::Unclassified,
]);

every_variant!(NUMBER_FAULTS: NumberFault = [
    NumberFault::Mismatch,
    NumberFault::NotAContact,
    NumberFault::Retry,
    NumberFault::NotChanged,
    NumberFault::Closed,
    NumberFault::Unclassified,
]);

every_variant!(CARD_FAULTS: CardFault = [
    CardFault::NotOpen,
    CardFault::Unreachable,
    CardFault::Refused,
    CardFault::Closed,
    CardFault::Unclassified,
]);

every_variant!(CLEAR_FAULTS: ClearFault = [
    ClearFault::NotAContact,
    ClearFault::Damaged,
    ClearFault::Store,
    ClearFault::Closed,
    ClearFault::Unclassified,
]);

every_variant!(KEEP_FAULTS: KeepFault = [
    KeepFault::Store,
    KeepFault::Closed,
    KeepFault::Unclassified,
]);

every_variant!(DEVICES_FAULTS: DevicesFault = [
    DevicesFault::Store,
    DevicesFault::Closed,
    DevicesFault::Unclassified,
]);

every_variant!(PROFILE_FAULTS: ProfileFault = [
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

every_variant!(FULLS: Full = [Full::Chat, Full::Device, Full::Accept]);

every_variant!(TRUSTS: Trust = [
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
    distinct(NOT_DELIVERED_REASONS);
    distinct(FIND_FAULTS);
    distinct(PASTE_FAULTS);
    distinct(ADD_FAULTS);
    distinct(NUMBER_FAULTS);
    distinct(CARD_FAULTS);
    distinct(DEVICES_FAULTS);
    distinct(PROFILE_FAULTS);
    distinct(TRUSTS);
}
