// SPDX-License-Identifier: AGPL-3.0-only
//! What the app shell needs from the chat runtime of the account backend.
//!
//! [`ChatBackend`] is the port: the sum of [`SessionPort`], [`ContactsPort`],
//! [`RequestsPort`], [`TalkPort`], [`HistoryPort`] and [`StoredPort`]. Its value
//! types and its typed outcomes are plain Rust of the client: no type of the
//! account library, of the transport, of the async runtime or of the UI runtime
//! is named here.
//!
//! The runtime runs on a thread of the backend. After the first run handed it
//! the open account, [`SessionPort::start`] opens the inbox and starts the
//! loop that reads it; what the loop finds comes out of
//! [`SessionPort::next_event`], one event at a time, in order.
//!
//! Text from the network (a display name, a message) is untrusted: a screen
//! shows it as a text node only, and its `Debug` prints its length and never
//! the text, so a stray `{:?}` writes no name and no message into a log.
//!
//! The real backend never has a placeholder path.

mod contacts;
mod delivery;
mod history;
mod requests;
mod session;
mod stored;
mod talk;

use std::fmt;

use crate::port::devices::RemovalWait;
use crate::port::first_run::{AccountNumber, NodeAddress};
use crate::port::username::OwnName;
use crate::text::names::{first_visible, reads_as_account_number};

pub use contacts::ContactsPort;
pub use delivery::{Delivery, NotDeliveredWhy, Rest, RowKey, Told};
pub use history::HistoryPort;
pub use requests::{
    AcceptFault, Accepted, RequestDeleteFault, RequestKey, RequestLine, RequestList, RequestText,
    RequestTexts, RequestTrust, RequestsPort, StrangersFault, TextsFault,
};
pub use session::SessionPort;
pub use stored::{StoredChats, StoredPort, StoredRequests};
pub use talk::TalkPort;

pub use crate::port::first_run::PortFuture;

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

/// A name from the network or from the person: a display name, or the account
/// number when the contact has chosen none. Untrusted when shown.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactName {
    /// The text.
    text: String,
    /// `true` for a name the person chose; `false` when the text is the
    /// account number.
    named: bool,
}

impl ContactName {
    /// A name the person chose.
    #[must_use]
    pub const fn chosen(text: String) -> Self {
        Self { text, named: true }
    }

    /// The account number `number`, in the place of a name nobody chose: the
    /// form a message request shows, so the two are matched by eye.
    #[must_use]
    pub fn unnamed(number: &AccountNumber) -> Self {
        Self {
            text: number.text().to_owned(),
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

/// The name `text`, or `None` for one with no character a reader sees
/// ([`first_visible`]).
pub(crate) fn drawn_name(text: &str) -> Option<ContactName> {
    first_visible(text).map(|_| ContactName::chosen(text.to_owned()))
}

/// The display name `text` that another person signed, or `None` for one that
/// is not shown as a name: one that draws nothing ([`drawn_name`]), and one in
/// the form of an account number ([`reads_as_account_number`]), which would
/// stand where the client writes the number of an unnamed account. Every display
/// name that another person signed is read here.
pub(crate) fn signed_name(text: &str) -> Option<ContactName> {
    drawn_name(text).filter(|_| !reads_as_account_number(text))
}

/// The name of a person with no alias: the display name they signed
/// ([`signed_name`]), else the username `username` they are known by, unless it
/// has the form of an account number too: it stands alone, with no number beside
/// it.
fn chosen_name(signed: Option<&str>, username: Option<&ContactName>) -> Option<ContactName> {
    signed.and_then(signed_name).or_else(|| {
        username
            .filter(|username| !reads_as_account_number(username.text()))
            .cloned()
    })
}

/// The name a person with no alias is shown by: the one they chose
/// ([`chosen_name`]), else their account `number`.
pub(crate) fn shown_name(
    signed: Option<&str>,
    username: Option<&ContactName>,
    number: &AccountNumber,
) -> ContactName {
    chosen_name(signed, username).unwrap_or_else(|| ContactName::unnamed(number))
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
    /// The own account id in hex.
    pub hex: AccountHex,
    /// The display name this device signed last, if any.
    pub name: Option<ContactName>,
    /// The username this device published last in the public network, if any.
    /// Also `None` on a device that was removed from the account, where it does
    /// not say that no node holds a username.
    pub username: Option<OwnName>,
}

impl Me {
    /// The own name as a contact most likely sees it, by the one rule of the
    /// names in the list, with the username that is published: `None` when a
    /// contact sees the account number. A guess: a contact who gave an alias,
    /// or who added this person by username, may see another one.
    #[must_use]
    pub fn name_for_contacts(&self) -> Option<ContactName> {
        let published = self
            .username
            .as_ref()
            .filter(|held| held.is_published())
            .map(|held| ContactName::chosen(held.name.clone()));
        chosen_name(
            self.name.as_ref().map(ContactName::text),
            published.as_ref(),
        )
    }
}

impl fmt::Debug for Me {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Me")
            .field("account", &self.account)
            .field("hex", &self.hex)
            .field("name", &self.name)
            .field("username", &self.username)
            .finish()
    }
}

/// What the person did when the contact was first accepted on this device, as
/// the account library keeps it: for the words of its chat only. A message goes
/// the same way to every contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddedBy {
    /// The person added its contact card.
    Card,
    /// The person added it from a search.
    Username,
    /// The person accepted its message request, or answered it.
    Request,
    /// This device does not know.
    NotKnown,
}

/// Whether a message of the contact was stored on this device since the contact
/// was added, as the account library keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HasWritten {
    /// At least one was, also when the history was deleted since.
    Yes,
    /// None was. The contact may have written all the same: a message that
    /// could not be saved is not counted.
    NoneStored,
    /// This device cannot say.
    NotKnown,
}

/// What the account library keeps about how a contact came to be one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContactFacts {
    /// How it was added.
    pub added_by: AddedBy,
    /// Whether it has written.
    pub has_written: HasWritten,
}

impl ContactFacts {
    /// Nothing is known, so no text makes a claim.
    pub const NOT_KNOWN: Self = Self {
        added_by: AddedBy::NotKnown,
        has_written: HasWritten::NotKnown,
    };
}

/// One contact as a row of the side column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactLine {
    /// The account.
    pub account: AccountKey,
    /// The name to show.
    pub name: ContactName,
    /// The account id in hex: what the details show of a contact with no name.
    pub hex: AccountHex,
    /// The account number: what stands beside the name wherever the person
    /// decides about the contact.
    pub number: AccountNumber,
    /// The trust in the keys.
    pub trust: Trust,
    /// How it came to be a contact. The contact list alone says it: the row of
    /// a chat has [`ContactFacts::NOT_KNOWN`].
    pub facts: ContactFacts,
    /// What the contact chose to be called (or its account number), when
    /// `name` is the name the user gave the contact: that name stays shown
    /// beside it. `None` when the user gave no name.
    pub chosen: Option<ContactName>,
}

/// Where the next page of a list starts: of the contacts or of the chats. A
/// read gives it and the next read of the same list hands it back; only the
/// newest one of each list holds. It names no contact.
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

/// The newest message of a chat, as its row shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastMessage {
    /// When this device stored it, in milliseconds since 1970, UTC.
    pub time_ms: u64,
    /// Who wrote it.
    pub direction: Direction,
    /// The start of its text.
    pub preview: MessageText,
    /// The text is longer than `preview`.
    pub cut: bool,
    /// Where it is, for an own message; `None` for a message of the contact.
    pub delivery: Option<Delivery>,
}

/// One chat as a row of the side column: a contact with a history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatRowLine {
    /// The contact.
    pub contact: ContactLine,
    /// Its newest message.
    pub last: LastMessage,
    /// How many messages of the contact this device has not shown yet, as the
    /// account library counts them; 0 when there is none.
    pub unread: u64,
}

/// A page of the chats, the one with the newest message first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChatPage {
    /// The rows of the page.
    pub rows: Vec<ChatRowLine>,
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
    /// The first page of the chats, or why it was not read: a history that
    /// cannot be read does not keep the account from opening.
    pub chats: Result<ChatPage, ListFault>,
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

/// Which node answered at the address of the own node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeAnswer {
    /// The own node: it proved the id it was saved with.
    Itself,
    /// Another node: it proved another id. It was not used.
    Another,
}

/// Why a received message was not stored on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotSavedWhy {
    /// The history of the chat of its sender is full.
    ChatFull,
    /// The history of all the chats together is full.
    HistoryFull,
    /// Any other failure of the store: it says nothing about room.
    Other,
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
        /// Why it was not stored.
        why: NotSavedWhy,
        /// The text, for this session only.
        text: MessageText,
    },
    /// A message of a contact that this device cannot name yet: no node
    /// confirmed the device that sent it. It is not stored.
    Unnamed {
        /// The text, for this session only.
        text: MessageText,
    },
    /// The own message `row` to the contact `with` changed its delivery state.
    Delivery {
        /// The contact.
        with: AccountKey,
        /// The message.
        row: RowKey,
        /// Its state now.
        told: Told,
    },
    /// The message requests may have changed: the list is read again. It gives
    /// no notification.
    RequestsChanged {
        /// The account whose message was kept with its request; `None` when
        /// the runtime does not know whether a request changed.
        from: Option<AccountKey>,
    },
    /// What the app does by itself after an add came to its end, or it found
    /// that a card is not of its contact: the row of a contact may have changed,
    /// so the list is read again. It names no account and gives no notification.
    ContactsChanged,
    /// The link to the node changed.
    Link(LinkState),
    /// An account whose node was away at the start was opened again by itself,
    /// or cannot be: the node is there and something else is wrong.
    Opened(Result<(), StartFault>),
    /// A node answered at the address of the own node, the one the inbox is
    /// read on. The node of a contact is never reported here.
    OwnNode {
        /// The own node, as it was saved: its address holds its id.
        node: NodeAddress,
        /// Its name and port, without the id.
        name_and_port: String,
        /// Which node answered.
        answer: NodeAnswer,
    },
    /// The daily renewal of the own username had something to send: what this
    /// device holds of the username may have changed.
    UsernameChanged,
    /// Why the removal of a device is not finished, read after a round of the
    /// rotations: empty once nothing waits. It says nothing while nothing
    /// waits, and it gives no notification.
    RemovalWaits(Vec<RemovalWait>),
}

/// The largest message the account library sends, in UTF-8 bytes. A backend
/// test checks it against the library.
pub const MAX_MESSAGE_BYTES: usize = 60_000;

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
    /// Its place: the order of the messages, and where an older page ends.
    pub at: HistoryPosition,
    /// Its lasting key.
    pub row: RowKey,
    /// Who wrote it.
    pub direction: Direction,
    /// When this device stored it, in milliseconds since 1970, UTC.
    pub time_ms: u64,
    /// The text.
    pub text: MessageText,
    /// Where it is, for an own message; `None` for a message of the contact.
    pub delivery: Option<Told>,
    /// It is the message of a send that has not answered yet: the row of that
    /// send shows it until then.
    pub sending: bool,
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

/// What a send came to: the message is in the history of this device, and
/// the line of `slice` with the key `row` says where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendOutcome {
    /// The key of the stored message.
    pub row: RowKey,
    /// `true` when the keys of the contact changed and the send went ahead.
    pub warned: bool,
    /// The newest page of the history after the send; empty when it could not
    /// be read.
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

/// Why a chat was not marked as shown. Nothing changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShownFault {
    /// The chat does not hold the message any more.
    UnknownMessage,
    /// Anything else.
    Unclassified,
}

/// Why a send did not come to a [`SendOutcome`]. Nothing went out, except for
/// [`SendFault::NotSaved`] and [`SendFault::Closed`], which do not say.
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
    /// Too many messages that went out have no confirmation yet.
    TooManyUnconfirmed,
    /// A node did not answer: the own one or one of the contact. The library does
    /// not say which.
    Unreachable,
    /// A node, of either side as above, answered and refused.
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
    /// The account closed, or the runtime ended, before the send answered: it
    /// is not known whether the message went out, so the text is not offered
    /// again.
    Closed,
    /// Anything else.
    Unclassified,
}

impl SendFault {
    /// `true` when it is known that nothing went out.
    #[must_use]
    pub const fn nothing_went_out(self) -> bool {
        !matches!(self, Self::NotSaved | Self::Closed)
    }

    /// `true` when the same text may be sent again at once: nothing went out,
    /// and this device still sends.
    #[must_use]
    pub const fn retryable(self) -> bool {
        self.nothing_went_out() && !matches!(self, Self::DeviceRemoved)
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

/// Why the contacts, the chats or the message requests were not read.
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
    /// A username or a full username to look up, as typed. Untrusted when
    /// shown.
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

/// One account a search found. Not stored, not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The account.
    pub account: AccountKey,
    /// The username it published. Untrusted: names are not unique.
    pub username: ContactName,
    /// The account number: what tells two people of one name apart.
    pub number: AccountNumber,
}

/// The account a pasted contact card names, read by the account library and
/// not stored. The account is a claim until the add proves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardFound {
    /// The account the card names.
    pub account: AccountKey,
    /// Its account number.
    pub number: AccountNumber,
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
    /// How many messages of a request of this person the add deleted, because
    /// the person has since removed the device that sent them.
    pub removed: usize,
    /// What the add changed of the nodes this contact is looked for through.
    /// Says nothing about whom a card came from.
    pub nodes_changed: NodesChange,
}

/// What an add changed of the nodes a contact is looked for through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodesChange {
    /// Nothing, or the contact is new.
    None,
    /// They are the ones of the card now, for a contact the person had already.
    Card,
    /// The nodes of an earlier card are gone: it is the own node now.
    OwnNode,
}

/// What an add came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddAnswer {
    /// The contact was added.
    Added(Added),
    /// The library failed after it stored the contact, and its row of the list
    /// says so. The safety number is not known here.
    Kept(ContactLine),
}

impl From<Added> for AddAnswer {
    fn from(added: Added) -> Self {
        Self::Added(added)
    }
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

/// Why a search by username or by full username gave no list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindFault {
    /// The text is no username and no full username by the rules of the
    /// account library.
    Format,
    /// The part of a full username after its first `#` is not one: it is
    /// written wrong, or it has a `#` too.
    Suffix,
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
    /// The node of the card is at an address that is not public, and nothing
    /// was dialled there. Only the add of a card gives it: the add of a search
    /// result asks the own node.
    AddressNotPublic,
    /// The node did not answer.
    Unreachable,
    /// The node answered and refused.
    Refused,
    /// The account removed this device.
    DeviceRemoved,
    /// The store could not write the contact, and the contact list does not
    /// hold it.
    Store,
    /// The library failed and the contact list could not be read after it, or it
    /// stored the contact and nothing more could be read: it may be stored.
    NotKnown,
    /// The keys of this person are marked as changed and the person was never
    /// accepted: the number is compared first.
    KeysChanged,
    /// This person has a message request that this device cannot read.
    RequestUnreadable,
    /// The message history has no room for the messages of the request of
    /// this person.
    HistoryFull,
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

/// What the app shell asks of the chat runtime: the six ports in one.
///
/// One backend serves one shell, on the thread of the UI. A call that returns
/// a [`PortFuture`] has started its work when it returns.
pub trait ChatBackend:
    SessionPort + ContactsPort + RequestsPort + TalkPort + HistoryPort + StoredPort
{
}

impl<T: SessionPort + ContactsPort + RequestsPort + TalkPort + HistoryPort + StoredPort> ChatBackend
    for T
{
}

#[cfg(test)]
mod tests;
