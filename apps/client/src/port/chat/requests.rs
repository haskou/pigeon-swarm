// SPDX-License-Identifier: AGPL-3.0-only
//! The message requests: the accounts that wrote a first message and that the
//! person did not accept yet, apart from the contacts.
//!
//! Who is a stranger, how many requests are kept and what an accept moves are
//! rules of the account library. The client shows the list and hands back the
//! key of a row. No value of this module prints a name, an account number or
//! the text of a message.
//!
//! The texts of a request are read on their own, for one request at a time.
//! Whether this device refuses the first messages of strangers is a setting of
//! the account library too: what the client shows is what the library answers.

use std::fmt;
use std::sync::Arc;

use super::{AccountKey, ContactName, ListFault, MessageText, PortFuture, Trust};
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

/// A request that this device cannot read and that a deletion can be asked for.
/// A list makes a new key for each of them, and one key is equal to its clones
/// alone: nothing says whether two lists mean the same request. `Debug` prints
/// nothing of it.
#[derive(Clone)]
pub struct UnreadableKey(Arc<()>);

impl UnreadableKey {
    /// A key that no other request has.
    #[must_use]
    pub(crate) fn unique() -> Self {
        Self(Arc::new(()))
    }

    /// Whether this is the last clone of the key: nobody can ask for its
    /// request any more.
    #[must_use]
    pub(crate) fn is_last(&self) -> bool {
        Arc::strong_count(&self.0) == 1
    }
}

impl PartialEq for UnreadableKey {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for UnreadableKey {}

impl fmt::Debug for UnreadableKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UnreadableKey(..)")
    }
}

/// Every request the store holds, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestList {
    /// The requests this device can read.
    pub rows: Vec<RequestLine>,
    /// How many requests the store holds and this device cannot read.
    pub unreadable: usize,
    /// Those of them that a deletion can be asked for. The others stay in the count.
    pub deletable: Vec<UnreadableKey>,
}

/// The requests that one deletion of many is about, taken when the person was
/// asked. A request that came later is never one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestSet {
    /// Rows of the list.
    Listed(Vec<RequestKey>),
    /// Requests that this device cannot read.
    Unreadable(Vec<UnreadableKey>),
}

impl RequestSet {
    /// How many requests they are.
    #[must_use]
    pub const fn count(&self) -> usize {
        match self {
            Self::Listed(keys) => keys.len(),
            Self::Unreadable(keys) => keys.len(),
        }
    }
}

/// What a deletion of many requests came to. Together the counts are the
/// requests that were asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RequestsDeleted {
    /// How many were deleted.
    pub deleted: usize,
    /// How many are still there because this device cannot read them.
    pub unreadable: usize,
    /// How many were not there any more.
    pub gone: usize,
}

/// One message that came with a request. Untrusted when shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestText {
    /// When it arrived on this device, in milliseconds since 1970, UTC. Not
    /// when it was written: nobody says that here.
    pub time_ms: u64,
    /// The text.
    pub text: MessageText,
}

/// The messages that this device kept of a request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestTexts {
    /// The messages, oldest first.
    pub texts: Vec<RequestText>,
    /// More messages came with the request and this device did not keep them.
    /// How many is not known.
    pub not_kept: bool,
}

/// Why the messages of a request were not read. Nothing changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextsFault {
    /// There is no such request.
    Gone,
    /// What this device kept of the request cannot be read.
    Unreadable,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why the setting that refuses strangers was not read, or not set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrangersFault {
    /// The stored value cannot be read. The account library refuses strangers
    /// until it is set again.
    Damaged,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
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
    /// How many messages the request held right before the accept.
    pub texts: usize,
    /// Some messages of the request were never kept on this device.
    pub not_kept: bool,
}

impl Accepted {
    /// Whether a message of the request is in the chat now and none is missing
    /// that was never kept.
    #[must_use]
    pub const fn texts_in_chat(&self) -> bool {
        self.texts > self.removed && !self.not_kept
    }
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

/// Why a request, or the requests of a set, was not deleted. Nothing was
/// removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestDeleteFault {
    /// The account library holds no such request.
    NotARequest,
    /// The account is accepted already: it is a contact.
    Accepted,
    /// A record of the request itself cannot be read on this device.
    Unreadable,
    /// The history counter of another conversation does not read back. A deletion
    /// of one request or of a set reads all of them, so none works until that
    /// counter is repaired.
    HistoryUnreadable,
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

    /// The messages that this device kept of `request`, oldest first, in one
    /// read of the store. No node is asked. The store knows a request by its
    /// account: once a newer one took the place of `request`, these are the
    /// messages of the newer one, until the list is read again.
    fn request_texts(&self, request: RequestKey) -> PortFuture<Result<RequestTexts, TextsFault>>;

    /// Whether this device refuses the first messages of strangers. While the
    /// value cannot be read the account library refuses them.
    fn refuses_strangers(&self) -> PortFuture<Result<bool, StrangersFault>>;

    /// Sets whether this device refuses the first messages of strangers. What
    /// it is set to then is what [`Self::refuses_strangers`] says.
    fn set_refuse_strangers(&self, on: bool) -> PortFuture<Result<(), StrangersFault>>;

    /// Accepts `request`: its account becomes a contact and can write to the
    /// person. An account whose keys are marked as changed is refused,
    /// whatever the list showed, and so is a request whose place a newer one
    /// of the account took ([`AcceptFault::Gone`]).
    fn accept_request(&self, request: RequestKey) -> PortFuture<Result<Accepted, AcceptFault>>;

    /// Deletes `request` and what this device kept of it. The sender is told
    /// nothing, and can write again. A newer request of the account is not
    /// touched ([`RequestDeleteFault::NotARequest`]).
    fn delete_request(&self, request: RequestKey) -> PortFuture<Result<(), RequestDeleteFault>>;

    /// Deletes `requests` and no other, in one step. A newer request of an
    /// account is not touched: the older one counts as gone.
    fn delete_requests(
        &self,
        requests: RequestSet,
    ) -> PortFuture<Result<RequestsDeleted, RequestDeleteFault>>;
}
