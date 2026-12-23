// SPDX-License-Identifier: AGPL-3.0-only
//! The message requests: the accounts that wrote a first message and that the
//! person did not accept yet, apart from the contacts.
//!
//! Who is a stranger, how many requests are kept and what an accept moves are
//! rules of the account library. The client shows the list and hands back the
//! key of a row. A request carries no message text here, and no value of this
//! module prints a name or an account number.

use std::fmt;

use super::{AccountKey, ContactName, ListFault, PortFuture, Trust};
use crate::port::first_run::AccountNumber;

/// How far the person checked the keys of the sender of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestTrust {
    /// The number was never compared.
    NotCompared,
    /// The person compared the safety number and it matched.
    Compared,
    /// The keys changed since the last check: the number is compared before
    /// an accept.
    KeysChanged,
}

impl RequestTrust {
    /// What the trust `trust`, as the account library stores it, is for a
    /// request.
    #[must_use]
    pub const fn of(trust: Trust) -> Self {
        match trust {
            Trust::Verified => Self::Compared,
            Trust::NotVerified => Self::NotCompared,
            Trust::KeysChangedVerified | Trust::KeysChangedNotVerified => Self::KeysChanged,
        }
    }
}

/// Which request: its account, and when this device first saw it. An account
/// that writes again after its request went makes another one. The account
/// library counts the time in seconds, so two requests of one account in the
/// same second look the same. An accept or a deletion then still acts on the
/// account the person was asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestKey {
    /// The account that wrote.
    pub account: AccountKey,
    /// When this device first saw the request, in milliseconds since 1970,
    /// UTC.
    pub first_seen_ms: u64,
}

/// One request as a row of the list. `Debug` prints no name and no number.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestLine {
    /// The account that wrote.
    pub account: AccountKey,
    /// Its account number, shown beside the name in every place.
    pub number: AccountNumber,
    /// The name of its verified profile, when this device holds one.
    /// Untrusted when shown: the sender chose it.
    pub name: Option<ContactName>,
    /// When this device first saw the request, in milliseconds since 1970,
    /// UTC.
    pub first_seen_ms: u64,
    /// How far the person checked its keys.
    pub trust: RequestTrust,
}

impl RequestLine {
    /// Which request this is.
    #[must_use]
    pub const fn key(&self) -> RequestKey {
        RequestKey {
            account: self.account,
            first_seen_ms: self.first_seen_ms,
        }
    }

    /// Whether `other` is this same request.
    #[must_use]
    pub fn same_request(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl fmt::Debug for RequestLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestLine")
            .field("account", &self.account)
            .field("name", &self.name)
            .field("first_seen_ms", &self.first_seen_ms)
            .field("trust", &self.trust)
            .finish_non_exhaustive()
    }
}

/// Every request the store holds, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestList {
    /// The requests this device can read.
    pub rows: Vec<RequestLine>,
    /// How many requests the store holds and this device cannot read.
    pub unreadable: usize,
}

/// What an accept came to, once the account is a contact. The messages of the
/// request are in its chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Accepted {
    /// The account library could not make the automatic reply: no copy of it
    /// is at a node or waits to go out.
    pub no_reply: bool,
    /// How many messages of the request were deleted, because the person has
    /// since removed the device that sent them.
    pub removed: usize,
}

/// Why a request was not accepted. Nothing changed, except for
/// [`AcceptFault::Closed`], which says nothing about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptFault {
    /// The history of this device has no room for the messages of the
    /// request.
    HistoryFull,
    /// The node did not answer.
    Unreachable,
    /// The node answered and refused.
    Refused,
    /// The records the node served for the sender do not check out.
    RecordsDidNotCheck,
    /// The own account removed this device.
    DeviceRemoved,
    /// The keys of the sender are marked as changed: the number is compared
    /// first.
    KeysChanged,
    /// The messages of the request cannot be read on this device: it can only
    /// be deleted.
    Unreadable,
    /// The runtime holds no such request.
    Gone,
    /// The account library was busy.
    Busy,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why a request, or all of them, was not deleted. Nothing was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestDeleteFault {
    /// The account library holds no such request.
    NotARequest,
    /// The account is accepted already: it is a contact.
    Accepted,
    /// A record of the request cannot be read on this device.
    Unreadable,
    /// The store could not write the deletion.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// What the shell asks about the message requests.
pub trait RequestsPort {
    /// The whole list of requests, read from the store. No node is asked.
    fn requests(&self) -> PortFuture<Result<RequestList, ListFault>>;

    /// Accepts `request`: its account becomes a contact and can write to the
    /// person. An account whose keys are marked as changed is refused,
    /// whatever the list showed, and so is a request whose place a newer one
    /// of the account took ([`AcceptFault::Gone`]).
    fn accept_request(&self, request: RequestKey) -> PortFuture<Result<Accepted, AcceptFault>>;

    /// Deletes `request` and what this device kept of it. The sender is told
    /// nothing, and can write again. A newer request of the account is not
    /// touched ([`RequestDeleteFault::NotARequest`]).
    fn delete_request(&self, request: RequestKey) -> PortFuture<Result<(), RequestDeleteFault>>;

    /// Deletes every request the store holds, in one step. The answer is how
    /// many stay because this device cannot read them.
    fn delete_all_requests(&self) -> PortFuture<Result<usize, RequestDeleteFault>>;
}
