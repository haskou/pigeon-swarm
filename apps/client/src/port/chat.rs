// SPDX-License-Identifier: AGPL-3.0-only
//! What the app shell needs from the chat runtime of the account backend.
//!
//! [`ChatBackend`] is the port. Its value types and its typed outcomes are
//! plain Rust of the client: no type of the account library, of the transport,
//! of the async runtime or of the UI runtime is named here.
//!
//! The runtime runs on a thread of the backend. After the first run handed it
//! the open account, [`ChatBackend::start`] opens the inbox and starts the
//! loop that reads it; what the loop finds comes out of
//! [`ChatBackend::next_event`], one event at a time, in order.
//!
//! Text from the network (a display name, a message) is untrusted: a screen
//! shows it as a text node only, and its `Debug` prints its length and never
//! the text, so a stray `{:?}` writes no name and no message into a log.
//!
//! Each later call of the slice enters the trait in the step that builds it:
//! the real backend never has a placeholder path.

use std::fmt;

use crate::port::devices::{DeviceRow, DevicesFault};
pub use crate::port::first_run::PortFuture;
use crate::port::space::{ClearFault, KeepFault, KeepNewest, Space, SpaceFault};

/// The account of a contact, as the account library identifies it: 32 bytes.
/// Only a backend (and a test double) makes one; the UI never builds an
/// account key, it hands back one it was given. `Debug` prints no byte.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountKey([u8; 32]);

impl AccountKey {
    /// The key of the account with the bytes `bytes`.
    #[must_use]
    pub(crate) const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes of the account.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for AccountKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccountKey(..)")
    }
}

/// A name from the network or from the person: a display name, or the
/// account id in hex when the contact has chosen none. Untrusted when shown.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactName {
    /// The text.
    text: String,
    /// `true` for a name the person chose; `false` when the text is the
    /// account id in hex, which a screen draws in another look.
    named: bool,
}

impl ContactName {
    /// A name the person chose.
    #[must_use]
    pub const fn chosen(text: String) -> Self {
        Self { text, named: true }
    }

    /// The account id in hex, in the place of a name nobody chose.
    #[must_use]
    pub const fn unnamed(hex: String) -> Self {
        Self {
            text: hex,
            named: false,
        }
    }

    /// The text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// `true` for a name the person chose.
    #[must_use]
    pub const fn is_named(&self) -> bool {
        self.named
    }
}

impl fmt::Debug for ContactName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ContactName")
            .field("bytes", &self.text.len())
            .field("named", &self.named)
            .finish()
    }
}

/// The text of a message. Untrusted when shown. `Debug` prints its length.
#[derive(Clone, PartialEq, Eq)]
pub struct MessageText(String);

impl MessageText {
    /// The message `text`.
    #[must_use]
    pub const fn new(text: String) -> Self {
        Self(text)
    }

    /// The text.
    #[must_use]
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for MessageText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MessageText")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// The name the person typed for a contact: only this device keeps it. Untrusted
/// until the account library checks it. `Debug` prints its length.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalNameText(String);

impl LocalNameText {
    /// The typed text `text`.
    #[must_use]
    pub const fn new(text: String) -> Self {
        Self(text)
    }

    /// The text.
    #[must_use]
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for LocalNameText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocalNameText")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// The account id in lower-case hex, 64 digits, as the account library writes
/// it. Public data, but it names a contact: `Debug` prints its length.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountHex(String);

impl AccountHex {
    /// The hex `text` the account library wrote.
    #[must_use]
    pub(crate) const fn new(text: String) -> Self {
        Self(text)
    }

    /// The digits.
    #[must_use]
    pub fn digits(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccountHex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountHex")
            .field("digits", &self.0.len())
            .finish()
    }
}

/// How far the person trusts the keys of a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// The person compared the safety number.
    Verified,
    /// The number was never compared.
    NotVerified,
    /// A verified contact whose keys changed: sending is paused.
    KeysChangedVerified,
    /// A contact who was not verified and whose keys changed: a warning.
    KeysChangedNotVerified,
}

/// Who can find the person by username.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Findable {
    /// No username is published.
    NotPublished,
    /// Only somebody who has the full username.
    FullUsernameOnly,
    /// Anybody who searches for the name.
    ByName,
}

/// The person who uses this device: what the user bar shows.
#[derive(Clone, PartialEq, Eq)]
pub struct Me {
    /// The own account: its colour fills the own avatar and writes the own
    /// name in a conversation.
    pub account: AccountKey,
    /// The display name this device signed last, if any.
    pub name: Option<ContactName>,
    /// The username this device published last in the public network, if any.
    pub username: Option<String>,
    /// Who can find the person by that username.
    pub findable: Findable,
}

impl fmt::Debug for Me {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Me")
            .field("account", &self.account)
            .field("name", &self.name)
            .field("username", &self.username.as_ref().map(String::len))
            .field("findable", &self.findable)
            .finish()
    }
}

/// Whether a message can go to a contact.
///
/// A contact whose own card the person pasted in this session is written to at
/// the nodes of that card. A contact held without one (added by username, or
/// by a card in an earlier run) is written to by the runtime through the
/// introduction queue, at the target the library makes of it; the shell
/// offers the same composer for it, with a note over it until the contact
/// has written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// The card the contact issued is held in this session.
    PeerCard,
    /// Held with no card the contact issued.
    HeldOnly,
}

/// One contact as a row of the side column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactLine {
    /// The account.
    pub account: AccountKey,
    /// The name to show.
    pub name: ContactName,
    /// The account id in hex.
    pub hex: AccountHex,
    /// The trust in the keys.
    pub trust: Trust,
    /// Whether a message can go to it.
    pub route: Route,
    /// What the contact chose to be called (or the account id in hex), when
    /// `name` is the name the user gave the contact: that name stays shown
    /// beside it. `None` when the user gave no name.
    pub chosen: Option<ContactName>,
}

impl ContactLine {
    /// Whether the contact is held with no card it issued: written to
    /// through the introduction queue ([`Route::HeldOnly`]).
    #[must_use]
    pub const fn is_held(&self) -> bool {
        matches!(self.route, Route::HeldOnly)
    }
}

/// Where the next page of the contact list starts. A read gives it and the
/// next read hands it back; only the newest one holds. It names no contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContactsCursor(u64);

impl ContactsCursor {
    /// The cursor numbered `ticket`.
    #[must_use]
    pub const fn new(ticket: u64) -> Self {
        Self(ticket)
    }

    /// The number of the cursor.
    #[must_use]
    pub const fn ticket(self) -> u64 {
        self.0
    }
}

/// A page of the stored contact list, in the order of the list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContactPage {
    /// The rows of the page.
    pub rows: Vec<ContactLine>,
    /// How many contacts the store holds and this device cannot read: a count
    /// of the whole list.
    pub unreadable: usize,
    /// Where the next page starts; `None` when the list ends with this page.
    pub more: Option<ContactsCursor>,
}

/// What the runtime answers once the inbox is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartReport {
    /// The person who uses this device.
    pub me: Me,
    /// The contacts.
    pub contacts: ContactPage,
}

/// The state of the link to the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// The inbox reads the node.
    Connected,
    /// The node does not answer; the runtime tries again by itself.
    Unreachable,
    /// The account removed this device: nothing is read or sent any more.
    DeviceRemoved,
    /// The account is closed: nothing is read or sent any more.
    Closed,
}

/// Something the runtime found by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatEvent {
    /// A message of the contact `from` was stored in the history.
    Received {
        /// Who sent it.
        from: AccountKey,
    },
    /// A message of the contact `from` that this device could not store.
    ReceivedNotSaved {
        /// Who sent it.
        from: AccountKey,
        /// The text, for this session only.
        text: MessageText,
    },
    /// A message from someone this device cannot name yet. It is not stored.
    Unnamed {
        /// The text, for this session only.
        text: MessageText,
    },
    /// A message sent in this run changed its delivery state.
    Delivery {
        /// The send.
        send: SendRef,
        /// Its state now.
        state: Delivery,
    },
    /// The link to the node changed.
    Link(LinkState),
}

/// The largest message the account library sends, in UTF-8 bytes. A backend
/// test checks it against the library.
pub const MAX_MESSAGE_BYTES: usize = 257_991;

/// The place of a message in the history of one conversation: 0 is the
/// oldest. Only a backend (and a test double) makes one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HistoryPosition(u64);

impl HistoryPosition {
    /// The position `place`.
    #[must_use]
    pub(crate) const fn new(place: u64) -> Self {
        Self(place)
    }

    /// The place.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for HistoryPosition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "HistoryPosition({})", self.0)
    }
}

/// One send of this run, as the runtime counts them. Only a backend (and a
/// test double) makes one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SendRef(u64);

impl SendRef {
    /// The send numbered `number`.
    #[must_use]
    pub(crate) const fn new(number: u64) -> Self {
        Self(number)
    }
}

impl fmt::Debug for SendRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SendRef({})", self.0)
    }
}

/// Who wrote a message of the history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// This account.
    Sent,
    /// The contact.
    Received,
}

/// One message of the history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Its place.
    pub at: HistoryPosition,
    /// Who wrote it.
    pub direction: Direction,
    /// When this device stored it, in milliseconds since 1970, UTC.
    pub time_ms: u64,
    /// The text.
    pub text: MessageText,
}

/// One page of the history of a conversation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HistorySlice {
    /// The messages, oldest first.
    pub lines: Vec<Line>,
    /// `true` when the history became shorter than the page asked for: the
    /// newest page was read instead, and the positions shown before no
    /// longer hold.
    pub reset: bool,
}

/// Why no node took a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotDeliveredWhy {
    /// No node could be reached.
    Unreachable,
    /// It waited too long.
    Expired,
    /// The contact removed that device.
    Revoked,
    /// The account of the contact is closed.
    AccountSealed,
    /// That device is no longer active.
    DeviceNotActive,
    /// The contact is no longer a contact.
    ContactGone,
    /// A node took it, and the contact's device never confirmed that it
    /// arrived: it may be lost.
    Unacknowledged,
    /// The message is gone from the history of this device.
    HistoryGone,
}

/// Where a message sent in this run is. "Sent" means a node took it, not
/// that the contact read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// No node took it yet; the runtime sends it again.
    Waiting,
    /// A node took it.
    Sent,
    /// It will not go out.
    NotDelivered(NotDeliveredWhy),
}

/// What a send came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendOutcome {
    /// The send, for its later delivery events.
    pub send: SendRef,
    /// Its place in the history, when it was stored.
    pub row: Option<HistoryPosition>,
    /// Where it is.
    pub delivery: Delivery,
    /// `true` when the keys of the contact changed and the send went ahead.
    pub warned: bool,
    /// `false` when this device could not store it: it was sent, and is
    /// shown for this session only.
    pub saved: bool,
    /// The newest page of the history after the send.
    pub slice: HistorySlice,
}

/// Why a page of the history was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryFault {
    /// The stored conversation cannot be read on this device.
    Damaged,
    /// The store could not be read.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why a message was not sent. Nothing went out, except for
/// [`SendFault::NotSaved`], which says nothing about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendFault {
    /// A verified contact whose keys changed: sending is paused.
    Paused,
    /// The records the node served for the contact do not check out.
    RecordsDidNotCheck,
    /// The account is the own one.
    OwnAccount,
    /// Too many messages wait to go out.
    OutboxFull,
    /// The node did not answer.
    Unreachable,
    /// The node answered and refused.
    Refused,
    /// The account removed this device.
    DeviceRemoved,
    /// No copy of the message was made, so no node took it and none queued
    /// it.
    NotSent,
    /// The text would pass the size bound of this conversation on this
    /// device. Nothing was sent; room makes the same text go.
    ConversationFull,
    /// The text would pass the size bound of the whole history of this
    /// device. Nothing was sent; room makes the same text go.
    HistoryFull,
    /// This device could not write the text to its history. The library does
    /// not say whether a copy went out before the write failed, so the text
    /// is not offered again.
    NotSaved,
    /// Longer than [`MAX_MESSAGE_BYTES`].
    TooLong,
    /// Nothing to send.
    Empty,
    /// The account library was busy.
    Busy,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

impl SendFault {
    /// `true` when the same text may be sent again at once: nothing went out.
    #[must_use]
    pub const fn retryable(self) -> bool {
        !matches!(self, Self::NotSaved)
    }
}

/// Why the runtime did not open the inbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartFault {
    /// The runtime holds no open account: the first run did not hand one over.
    NotOpen,
    /// The node did not answer.
    Unreachable,
    /// The node answered and refused.
    Refused,
    /// The account removed this device.
    DeviceRemoved,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why the contacts were not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListFault {
    /// The list changed since the page before it: it is read again from its
    /// first page.
    Changed,
    /// The store could not be read.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// A text of a form the client never reads beyond its length in `Debug`.
macro_rules! typed_text {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(String);

        impl $name {
            /// The text as typed or pasted.
            #[must_use]
            pub const fn new(text: String) -> Self {
                Self(text)
            }

            /// The text.
            #[must_use]
            pub fn as_text(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_struct(stringify!($name))
                    .field("bytes", &self.0.len())
                    .finish()
            }
        }
    };
}

typed_text! {
    /// A name to look up, as typed, without the spaces around it. Untrusted
    /// when shown.
    SearchText
}

typed_text! {
    /// A contact card as pasted. Untrusted: it goes unread to the account
    /// library, and no screen shows it.
    PastedCard
}

typed_text! {
    /// A safety number as typed, to compare with the one of the account
    /// library. It is no secret, but it is not shown back.
    TypedNumber
}

typed_text! {
    /// The own contact card as text: public data, to copy and send.
    CardText
}

/// The number of groups of a safety number.
pub const NUMBER_GROUPS: usize = 12;
/// The digits of one group.
pub const GROUP_DIGITS: usize = 5;

/// The safety number of the own account and a contact: 12 groups of 5 digits.
/// Public data, the same on both sides. Only a backend (and a test double)
/// makes one, from the digits of the account library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyNumber {
    /// The groups, in order.
    groups: Vec<String>,
}

impl SafetyNumber {
    /// The number of `digits`, with every space dropped: 60 ASCII digits, or
    /// `None`.
    #[must_use]
    pub(crate) fn from_digits(digits: &str) -> Option<Self> {
        let digits: Vec<char> = digits.chars().filter(|c| *c != ' ').collect();
        if digits.len() != NUMBER_GROUPS * GROUP_DIGITS || !digits.iter().all(char::is_ascii_digit)
        {
            return None;
        }
        let groups = digits
            .chunks(GROUP_DIGITS)
            .map(|group| group.iter().collect())
            .collect();
        Some(Self { groups })
    }

    /// The groups, in order.
    #[must_use]
    pub fn groups(&self) -> &[String] {
        &self.groups
    }
}

/// One account a search by name found. Not stored, not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The account.
    pub account: AccountKey,
    /// The username it published. Untrusted: names are not unique.
    pub username: ContactName,
    /// The account id in hex: what tells two people of one name apart.
    pub hex: AccountHex,
}

/// The account a pasted contact card names, read by the account library and
/// not stored. The account is a claim until the add proves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardFound {
    /// The account the card names.
    pub account: AccountKey,
    /// The account id in hex.
    pub hex: AccountHex,
}

/// A contact that was added: the row it has now, the username it was found
/// by (none for a card), and the safety number to compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    /// The contact, with the trust the account library stores.
    pub contact: ContactLine,
    /// The username of the search, for a contact found by name.
    pub username: Option<ContactName>,
    /// The safety number of the own account and the contact.
    pub number: SafetyNumber,
}

/// Why the own contact card could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardFault {
    /// The runtime holds no open account.
    NotOpen,
    /// The node did not answer.
    Unreachable,
    /// The node answered and refused: it does not serve this device.
    Refused,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why a search by name gave no list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindFault {
    /// The text is no username by the rules of usernames.
    Format,
    /// A full username with the part after the `#`: not searchable yet.
    FullHandle,
    /// The search did not finish.
    NotComplete,
    /// The node did not answer.
    Unreachable,
    /// The node answered and refused.
    Refused,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why a pasted text was not read as a contact card. Nothing is added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteFault {
    /// The text is not the text form of a card at all.
    NotACard,
    /// Larger than any card.
    TooLarge,
    /// Shorter than its own header says.
    Truncated,
    /// A card of a version this app does not know.
    UnknownVersion,
    /// The card names no node, or too many.
    InvalidCount,
    /// A node address of the card cannot be used.
    Unusable,
    /// Something follows the card.
    TrailingBytes,
    /// The account is closed, or the runtime ended.
    Closed,
}

/// Why a contact was not added. Nothing is stored, except where the account
/// library says otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddFault {
    /// The records the node served do not check out.
    RecordsDidNotCheck,
    /// The account is the own one.
    OwnAccount,
    /// The result or the card is no longer the one the runtime holds.
    Gone,
    /// The node did not answer.
    Unreachable,
    /// The node answered and refused.
    Refused,
    /// The account removed this device.
    DeviceRemoved,
    /// The store could not write the contact.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why a safety number was not shown or not compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberFault {
    /// The typed number is not the safety number: nothing changed.
    Mismatch,
    /// The runtime holds no such contact.
    NotAContact,
    /// The trust of the contact changed meanwhile.
    Retry,
    /// The keys of the contact did not change since the last check: there is
    /// nothing to confirm.
    NotChanged,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why a contact was not deleted. Nothing was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteFault {
    /// The runtime holds no such contact, or it is deleted already.
    NotAContact,
    /// The store could not write the deletion.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// Why a contact was not aliased. The name is as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasFault {
    /// The text has no character that draws anything.
    Empty,
    /// The text is longer than a name may be.
    TooLong,
    /// The text holds a control character.
    ControlCharacter,
    /// The runtime holds no such contact, or it is deleted already.
    NotAContact,
    /// The store could not write the name.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// Anything else.
    Unclassified,
}

/// What the app shell asks of the chat runtime.
///
/// One backend serves one shell, on the thread of the UI. A call that returns
/// a [`PortFuture`] has started its work when it returns.
pub trait ChatBackend {
    /// Opens the inbox of the account the first run handed over, reads the
    /// person and the contacts, and starts the loop that reads the inbox. A
    /// second call after a fault tries again; one after success starts nothing
    /// twice and answers from fresh reads.
    fn start(&self) -> PortFuture<Result<StartReport, StartFault>>;

    /// The next event of the runtime, or `None` once the runtime ended. One
    /// caller only.
    fn next_event(&self) -> PortFuture<Option<ChatEvent>>;

    /// A page of the contact list the store holds. With `after` set, the page
    /// that starts at that cursor; a cursor that is not the newest one gives
    /// [`ListFault::Changed`]. With `after` unset, the list from its first
    /// row, as many rows as `at_least` asks for when the list has so many and
    /// one page otherwise.
    fn contacts(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ContactPage, ListFault>>;

    /// The own contact card as text, to copy and send to someone.
    fn own_card(&self) -> PortFuture<Result<CardText, CardFault>>;

    /// The accounts that published the name `typed`. Stores nothing; the
    /// runtime keeps the list for [`ChatBackend::add_found`].
    fn search(&self, typed: &SearchText) -> PortFuture<Result<Vec<Found>, FindFault>>;

    /// Adds the account `account` of the last search as a contact.
    fn add_found(&self, account: AccountKey) -> PortFuture<Result<Added, AddFault>>;

    /// Reads the pasted text as a contact card. Stores nothing; the runtime
    /// keeps the card for [`ChatBackend::add_card`].
    fn read_card(&self, pasted: &PastedCard) -> PortFuture<Result<CardFound, PasteFault>>;

    /// Adds the account `account` of the last card read as a contact.
    fn add_card(&self, account: AccountKey) -> PortFuture<Result<Added, AddFault>>;

    /// The safety number of the own account and the contact `account`.
    fn safety_number(&self, account: AccountKey) -> PortFuture<Result<SafetyNumber, NumberFault>>;

    /// Compares `typed` with the safety number of the contact `account` and,
    /// when it is that number, records the contact as verified. The answer
    /// is the trust the account library stores after the call, read back.
    fn verify(
        &self,
        account: AccountKey,
        typed: &TypedNumber,
    ) -> PortFuture<Result<Trust, NumberFault>>;

    /// One page of the conversation with the contact `account`: the newest
    /// when `older` is `None`, else the messages before `older`.
    fn page(
        &self,
        account: AccountKey,
        older: Option<HistoryPosition>,
    ) -> PortFuture<Result<HistorySlice, HistoryFault>>;

    /// Sends `text` to the contact `account`.
    fn send(
        &self,
        account: AccountKey,
        text: MessageText,
    ) -> PortFuture<Result<SendOutcome, SendFault>>;

    /// The delivery state of the send `send` of this run as the runtime
    /// holds it now, or `None` when the runtime does not follow it. It asks
    /// the account library for nothing.
    fn delivery(&self, send: SendRef) -> PortFuture<Option<Delivery>>;

    /// Deletes the whole history of the chat with `account` from this device
    /// only. The contact keeps its own copy and is told nothing; the chat and
    /// the contact stay.
    fn delete_history(&self, account: AccountKey) -> PortFuture<Result<(), ClearFault>>;

    /// Deletes the contact `account` from this device: the contact, its keys,
    /// its queued messages and the history of the chat with it. The contact
    /// is told nothing, and can still write to this account.
    fn delete_contact(&self, account: AccountKey) -> PortFuture<Result<(), DeleteFault>>;

    /// Gives the contact `account` the name `name`, which only this device
    /// keeps: it is never published or sent, and the contact is told nothing.
    /// The contact list shows it from the next read.
    fn set_alias(
        &self,
        account: AccountKey,
        name: &LocalNameText,
    ) -> PortFuture<Result<(), AliasFault>>;

    /// Removes the name the user gave the contact `account`: the contact is
    /// shown by the name it chose again. A contact with no such name stays as
    /// it is. The contact list shows it from the next read.
    fn clear_alias(&self, account: AccountKey) -> PortFuture<Result<(), AliasFault>>;

    /// How full the history of this device is, and the retention that is set.
    fn history_space(&self) -> PortFuture<Result<Space, SpaceFault>>;

    /// Sets the retention: `Some` keeps the newest messages of each chat and
    /// deletes the older ones now and again later, `None` keeps every
    /// message.
    fn set_keep(&self, keep: Option<KeepNewest>) -> PortFuture<Result<(), KeepFault>>;

    /// The devices of the own account, one row for each device key the account
    /// library lists, with the state of each. Nothing is asked of the network.
    fn own_devices(&self) -> PortFuture<Result<Vec<DeviceRow>, DevicesFault>>;

    /// Locks the app: every call in flight is stopped, the loop that reads
    /// the inbox and the re-check of the own device list stop, and the account
    /// is closed and its lock on the profile is free when the answer comes.
    /// The runtime stays, and holds no account until the first run hands one
    /// over again. Events the old account queued and nobody read are dropped,
    /// so none reaches the next one. A runtime that holds no account has
    /// nothing to lock.
    fn lock(&self) -> PortFuture<()>;
}

#[cfg(test)]
mod tests;
