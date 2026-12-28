// SPDX-License-Identifier: AGPL-3.0-only
//! The app after the first run: the shell around every chat screen.
//!
//! [`Shell`] holds what the shell shows: the link to the node, the person who
//! uses this device, the contacts and the chats of the side column, the message
//! requests, the main pane, the add flow over it, the own contact card, the
//! messages from senders this device cannot name yet, the two ways to free space
//! when the history is full: deleting the history of a chat, and the settings
//! page that says how many messages each chat keeps, the deletion of a contact,
//! and the check of the paper copy of the recovery seed. [`Shell::apply`] is the
//! one way it changes. An event is a press of the person, an answer of the chat
//! port, or an event of the chat runtime; what it asks the driver to do next is
//! a [`ShellEffect`].
//!
//! A refused event changes nothing. A control the client does not build yet
//! never reaches the model: the screen draws its marker and the control does
//! nothing.
//!
//! Trust is never decided here: a contact is shown as verified only when an
//! answer of the port says so.
//!
//! The shell is the app of a device that belongs to its account. A device that
//! was removed never gets here: it has a model of its own
//! ([`removed`](super::removed)).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::account_at::WithoutPress;
use super::first_run::PasswordDoubt;
use super::first_run::notices::OverPage;
use super::node_copy::{NodeBox, NodeCopy};
use crate::port::account_at::AccountAt;
use crate::port::chat::{
    AcceptFault, Accepted, AccountKey, AddAnswer, AddFault, AliasFault, CardFault, CardFound,
    CardText, ChatEvent, ChatPage, ContactLine, ContactName, ContactPage, ContactsCursor,
    DeleteFault, DeleteUnsentFault, DeviceLine, DeviceLineId, DeviceLinesFault, FindFault,
    Findable, Found, HistoryFault, HistorySlice, KnownNames, ListFault, LocalNameText, Me,
    MessageText, NotEnded, NumberFault, PasteFault, PastedCard, RequestDeleteFault, RequestKey,
    RequestList, RequestSet, RequestTexts, RequestsDeleted, RowKey, SafetyNumber, SearchText,
    SendFault, SendOutcome, ShownFault, StartFault, StartReport, StoreFault, StrangersFault,
    TextsFault, Told, Trust, TypedNumber,
};
use crate::port::devices::{DeviceNameFault, DevicesFault, OwnDeviceId, OwnDevices};
use crate::port::first_run::{
    AccountNumber, NodeAddress, NodeEntry, NodeId, NodeRefusal, NotRemoved, ReachedNode, SavedNode,
};
use crate::port::paper::{PaperCopy, PaperFault};
use crate::port::password::{ChangeFault, PasswordChanged};
use crate::port::profile::{ProfileEntry, ProfileFault, ProfileView};
use crate::port::public_copy::NotCopied;
use crate::port::senders::SenderPlace;
use crate::port::space::{ClearFault, KeepFault, KeepNewest, Space, SpaceFault};
use crate::port::username::{OwnName, TypedName, UsernameFault, UsernameWrite, Written};
use crate::secret::PasswordVerdict;
use crate::text::Language;

pub mod account;
pub mod add;
pub mod alias;
pub mod alike;
pub mod card;
pub mod chats;
pub mod contact_devices;
pub mod contacts;
pub mod conversation;
pub mod cut;
pub mod delivery;
pub mod details;
pub mod device_name;
pub mod devices;
pub mod end;
pub mod erase;
pub mod fresh;
pub mod full;
pub mod keep;
pub mod language;
pub mod link;
pub mod lock;
pub mod name_note;
mod node_account;
pub mod node_copy;
pub mod nodes;
pub mod official;
pub mod op;
pub mod own_node;
pub mod password;
pub mod pending;
pub mod profile;
pub mod qr;
pub mod removal;
pub mod requests;
pub mod security;
pub mod settings;
pub mod shown;
pub mod spoken;
pub mod stored;
mod stored_choice;
pub mod strangers;
pub mod strings;
pub mod subject;
pub mod time;
pub mod unsaved;
pub mod unsent;
pub mod username;
pub mod verify;

#[cfg(test)]
mod tests;

pub use add::{AddFlow, AddKeys, AddPhase, AddStep, Way};
pub use alias::{Alias, Unalias};
pub use alike::{Names, ShortNumber, Whose};
pub use card::OwnCard;
pub use chats::{Chats, Column, ColumnRow};
pub use contact_devices::{ContactDevices, DrawnLine, SETTLED_AFTER};
pub use contacts::{Contacts, REQUEST_CAP};
pub use conversation::{ContactRead, Conversation, Ends, Gate, LocalLine, News, Owed, PageRead};
pub use cut::{Cuts, MessageKey, Opened};
pub use delivery::{Beside, Drawn, Mark, PausedPlace, offers_again};
pub use details::{ContactProfile, Details, Number};
pub use device_name::{DeviceNamePress, DeviceNaming};
pub use devices::{ActiveDevices, DevicesPage};
pub use end::{End, EndPlace, Growth, Hold};
pub use erase::Erase;
pub use fresh::{Fresh, FreshLine, FreshWords};
pub use full::Full;
pub use keep::{Choice, Form, Read, Retention, Save};
pub use language::Note as LanguageNote;
pub use link::Link;
pub use lock::Dropped;
pub use name_note::{HELD_FOR, NameNote, NoteSays};
pub use nodes::{
    Check as NodeCheck, Entry as NodeEntryState, NewStep, News as NodesNews, NodePlace, NodesPage,
    Question as NodeQuestion, RemovalPress, RemoveNode, UseNew,
};
pub use op::Op;
pub use own_node::OwnNode;
pub use password::{ChangeState, NotDone, PasswordField, PasswordPage, Revealed};
pub use pending::{
    Composer, ComposerPhase, Excess, FieldWord, Outgoing, Pending, SendTicket, TextOf,
};
pub use profile::{EditState, ProfilePage, ProfileRead};
pub use qr::{Qr, QrMatrix};
pub use removal::Removal;
pub use requests::{Chosen, RequestAsk, Requests, RequestsPane, Said, Texts};
pub use security::{NotRight, Opener, SecurityPage};
pub use settings::{KeepPage, Page};
pub use shown::Marks;
pub use spoken::{SPOKEN_EVERY, Spoken};
pub use stored::{Kept, Stored};
pub use stored_choice::StoredChoice;
pub use strangers::{Setting, Strangers};
pub use subject::Subject;
pub use unsaved::Unsaved;
pub use unsent::{LeftUnsent, UnsentDeletion};
pub use username::{NameEdit, NameRead, UsernamePage, WayOn};
pub use verify::Check;

/// The number of messages from unnamed senders the shell keeps: the newest.
pub const UNNAMED_KEPT: usize = 20;

/// The number of messages this device could not store that the shell keeps
/// for each contact: the newest.
pub const LOCAL_KEPT: usize = 50;

/// The state of the shell. The main pane with the open chat, the number of the
/// last opening, the counters that give out ids (`next_local`, `next_ticket`,
/// `next_op`), and the four fields of a running lock (that it runs, what it
/// dropped, whether this device was removed, and the own name for the unlock
/// screen) are private: only the shell and its modules write them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shell {
    /// The link to the node.
    pub link: Link,
    /// Whether what this device keeps was read.
    pub stored: Stored,
    /// The person who uses this device, once the store was read.
    pub me: Option<Me>,
    /// The contacts of the side column.
    pub contacts: Contacts,
    /// The chats of the side column.
    pub chats: Chats,
    /// The names that are compared: those of every contact, not only of the
    /// pages read.
    pub names: Names,
    /// What the open question about one account says of its name. In a box: a
    /// shell seldom has one.
    pub name_note: Option<Box<NameNote>>,
    /// The chats that are being marked as shown.
    pub marks: Marks,
    /// The message requests, apart from the contacts.
    pub requests: Requests,
    /// What the main pane shows.
    main: Main,
    /// The add flow, when it is open over the main pane.
    pub add: Option<AddFlow>,
    /// The own contact card, once asked for.
    pub card: OwnCard,
    /// Messages from senders this device cannot name yet, oldest first. They
    /// are kept for this session only, at most [`UNNAMED_KEPT`].
    pub unnamed: Vec<LocalLine>,
    /// How much of each of them is drawn.
    pub cuts: Cuts,
    /// The own messages "Try again" stored a new message for in this run, by
    /// contact, until a page shows the new one: they offer it no more.
    pub sent_again: BTreeMap<AccountKey, BTreeSet<RowKey>>,
    /// The composer of each contact, kept across a switch of the
    /// conversation, with why the last text was refused before it was sent.
    pub composers: BTreeMap<AccountKey, Composer>,
    /// The own messages sent from this window whose answer has not come, or
    /// that were refused, by contact, in the order of the sends; kept across
    /// a switch of the conversation.
    pub pending: BTreeMap<AccountKey, Vec<Pending>>,
    /// The messages that were not sent whose deletion runs or failed.
    pub not_deleted: BTreeMap<RowKey, UnsentDeletion>,
    /// Messages received in this session that this device could not store, by
    /// contact, oldest first, at most [`LOCAL_KEPT`] each. They are
    /// kept whatever conversation is open.
    pub local: BTreeMap<AccountKey, Vec<LocalLine>>,
    /// Which chats say that such a message found no room in the history.
    pub unsaved: Unsaved,
    /// The number the next message kept for this session only takes.
    next_local: u64,
    /// The number of the last opening of a chat.
    openings: u64,
    /// The ticket the next send takes.
    next_ticket: u64,
    /// The number the next operation takes. Every call whose answer must find
    /// the state that asked for it has one: on the contacts and the requests, on
    /// the pages of a chat, on the settings pages, on a node and on the devices.
    next_op: u64,
    /// The deletion of the history of a chat, as a dialog over the shell.
    pub erase: Option<Erase>,
    /// The deletion of a contact, as a dialog over the shell.
    pub removal: Option<Removal>,
    /// The accept or the deletion of a message request, as a dialog over the
    /// shell.
    pub request_ask: Option<RequestAsk>,
    /// The alias of a contact, as a dialog over the shell.
    pub alias: Option<Alias>,
    /// The removal of the alias of the contact of the details.
    pub unalias: Unalias,
    /// The chat whose history was deleted last: its empty conversation says
    /// so.
    pub deleted: Option<AccountKey>,
    /// The settings page, over the whole shell.
    pub settings: Option<KeepPage>,
    /// The retention while its page is closed: a save that still runs.
    pub retention: Retention,
    /// The setting that refuses the first messages of strangers.
    pub strangers: Strangers,
    /// Whether the chat list shows the last messages.
    pub previews: StoredChoice<bool>,
    /// At which messages of a group a chat names the sender.
    pub senders: StoredChoice<SenderPlace>,
    /// The Nodes page of the settings: what it shows while it is open.
    pub nodes: NodesPage,
    /// The last press of a Copy button of the Nodes page, while its box is on
    /// screen.
    pub node_copy: Option<NodeCopy>,
    /// The Devices page of the settings: what it shows while it is open.
    pub devices: DevicesPage,
    /// The change of the name of an own device, on that page.
    pub device_naming: DeviceNaming,
    /// The Security and recovery page of the settings: where the check of the
    /// paper copy is.
    pub security: SecurityPage,
    /// The change of the password: it goes on while its page is not open.
    pub password: PasswordPage,
    /// What the notices about the own devices draw over the shell and above it.
    pub over_page: OverPage,
    /// Whether another node answers at the address of the own saved node: the
    /// banner of every screen.
    pub own_node: OwnNode,
    /// The own node, once it said that it does not have the account.
    pub(crate) without_account: Option<NodeAddress>,
    /// Whether the account has two or more active devices, for the
    /// conversations.
    pub active_devices: ActiveDevices,
    /// The own profile of the Account page: what it shows while it is open.
    pub profile: ProfilePage,
    /// The page of the own username, and what it knows of the username.
    pub username: UsernamePage,
    /// The account number the first run gave this shell, for the Account page:
    /// `None` when the first run kept none.
    pub account_number: Option<AccountNumber>,
    /// The account is being locked: the shell holds nothing of it but the own
    /// display name for the unlock screen (`own_name`). While locking, accept the
    /// lock result and record the first device removal for the unlock screen.
    /// Ignore other late replies and runtime events.
    locking: bool,
    /// While the account is being locked: the messages the lock dropped.
    dropped: Dropped,
    /// While the account is being locked: this device was removed from it.
    removed: bool,
    /// While the account is being locked: the own display name for the unlock
    /// screen, cut short. No page of the shell shows it.
    own_name: Option<ContactName>,
}

/// What the main pane shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Main {
    /// The home: the way to add someone.
    Home,
    /// The details of one contact of the side column.
    Contact(Details),
    /// The conversation with one contact of the side column.
    Conversation(Conversation),
    /// The message requests.
    Requests(RequestsPane),
}

/// One event the shell takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEvent {
    /// A press of the person.
    User(UserEvent),
    /// The answer of a port call.
    Port(PortAnswer),
    /// An event of the chat runtime.
    Runtime(ChatEvent),
    /// The page says whether the end of the open chat is in view.
    End {
        /// What its end mark was drawn with.
        place: EndPlace,
        /// It is in view.
        in_view: bool,
    },
    /// The page says whether the message field of the open chat is empty, and
    /// nothing of what is typed in it.
    Field {
        /// The contact its form was drawn for.
        with: AccountKey,
        /// The generation of its form.
        form: u32,
        /// It is empty.
        empty: bool,
    },
    /// What the notices about the own devices draw over the shell and above it.
    OverPage(OverPage),
}

/// What the person can do in the shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserEvent {
    /// "Try again" after an open that failed.
    RetryStartPressed,
    /// "Home" in the left bar.
    HomePressed,
    /// The details of a contact.
    ContactPressed(AccountKey),
    /// The row of a contact in the side column: its conversation.
    ChatPressed(AccountKey),
    /// "Chat details" in the head of a conversation.
    DetailsPressed,
    /// "Send a message": the conversation with the contact just added, or
    /// with the contact of the details.
    SendMessagePressed,
    /// "Show older messages".
    OlderPressed,
    /// "Show more of it" under a message that is not drawn whole.
    MorePressed(MessageKey),
    /// The button over the end of the open chat: its newest message.
    NewestPressed,
    /// "Got it" on the line drawn with this number: a device of the contact was
    /// removed or added, and the person saw it.
    DeviceLineSeen(DeviceLineId),
    /// "Show more contacts" under the rows of the side column.
    MoreContactsPressed,
    /// The composer form of the conversation with `to`, with the text as
    /// typed. `to` is the contact the form was drawn for.
    SendSubmitted {
        /// The contact the form was drawn for.
        to: AccountKey,
        /// The text as typed.
        text: MessageText,
    },
    /// "Try again" under this own message.
    RetryPressed(RowKey),
    /// "Try again" under the own message of this send that was not sent.
    RetryPendingPressed(SendTicket),
    /// "Try again" under this message of an earlier run that was not sent.
    RetryUnsentPressed(RowKey),
    /// "Delete message" under this message that was not sent.
    DeleteUnsentPressed(RowKey),
    /// "Add a contact" or "New message": the add flow opens.
    AddPressed,
    /// A segment of the add flow: by username or by contact card.
    WayPressed(Way),
    /// The search form, with the text as typed.
    SearchSubmitted(SearchText),
    /// A result of the search: who is this, before anything is stored.
    ResultPressed(AccountKey),
    /// "Back" in the add flow.
    BackPressed,
    /// "Add …": the one press that stores a contact.
    AddConfirmed,
    /// The paste form, with the text as pasted.
    CardSubmitted(PastedCard),
    /// The close button or the backdrop of the add flow.
    CloseAddPressed,
    /// The person copied the own contact card.
    CardCopied,
    /// "Try again" after the own card could not be made.
    RetryCardPressed,
    /// "Type …’s number" or "Verify …": the comparison of the number opens.
    ComparePressed,
    /// The comparison form, with the number as typed.
    NumberSubmitted(TypedNumber),
    /// "Not now" in the comparison.
    CompareCancelled,
    /// "Delete chat history" in the details, or "Delete the history of this
    /// chat" on the notice of a full chat: the confirmation for the open chat.
    EraseThisPressed,
    /// "Delete the history of a chat" on the notice of a full history: the
    /// list of chats.
    ErasePickPressed,
    /// A chat of the list.
    EraseChatPicked(AccountKey),
    /// "Cancel", the cross or the backdrop of the deletion.
    EraseCancelled,
    /// "Delete history": the one press that deletes.
    EraseConfirmed,
    /// "Delete" in the details of a contact: the confirmation for that
    /// contact.
    DeletePressed,
    /// "Cancel", the cross or the backdrop of the deletion of a contact.
    DeleteCancelled,
    /// "Delete contact": the one press that deletes the contact.
    DeleteConfirmed,
    /// "Message requests" in the side column: the page.
    RequestsPressed,
    /// "Try again" on the page of the requests, after they could not be read.
    RequestsRetryPressed,
    /// A row of the requests: that request.
    RequestPressed(AccountKey),
    /// "Accept" on the request: its confirmation.
    RequestAcceptPressed,
    /// "Delete" on the request: its confirmation.
    RequestDeletePressed,
    /// "Try again" on the request, after its messages could not be read.
    RequestTextsRetryPressed,
    /// "Delete all" over the requests: its confirmation.
    RequestDeleteAllPressed,
    /// "Delete what cannot be read" under the requests: its confirmation.
    RequestDeleteUnreadablePressed,
    /// "Cancel", the cross, the backdrop or Escape of a dialog of the requests.
    RequestCancelled,
    /// The button that accepts or deletes what the dialog asks about.
    RequestConfirmed,
    /// "Set alias" in the details of a contact: the dialog for that contact.
    AliasPressed,
    /// "Cancel", the cross or the backdrop of the alias of a contact.
    AliasCancelled,
    /// "Save" in the alias of a contact, with the name as typed.
    AliasSubmitted(LocalNameText),
    /// "Remove alias" in the details of a contact: its alias goes.
    RemoveAliasPressed,
    /// "User settings" in the user menu, or "Choose how many messages to
    /// keep" on the notice of a full history: the settings page opens.
    SettingsPressed,
    /// The switch that refuses strangers.
    StrangersSwitched,
    /// "On" or "Off", while the setting that refuses strangers cannot be read.
    StrangersChosen(bool),
    /// "Back to chats" on the settings page.
    SettingsClosed,
    /// "Lock": the account closes and the app goes back to the unlock screen.
    LockPressed,
    /// Save in the message history card: the choice and the number as typed.
    KeepSubmitted {
        /// The choice.
        choice: Choice,
        /// The number as typed.
        typed: String,
    },
    /// "Delete older messages": the lowered or new retention is saved.
    KeepConfirmed,
    /// "Cancel" in the confirmation of the retention.
    KeepCancelled,
    /// An item of the menu of the settings: its page opens.
    SettingsPagePressed(Page),
    /// "Nodes" on the banner that says another node answered: the Nodes page
    /// opens.
    NodesPressed,
    /// "Use another node as entry" on the Nodes page: the form opens.
    NodeChangePressed,
    /// "Back" or "Cancel" on the form of the Nodes page.
    NodeLeft,
    /// The form of the Nodes page, with the node as typed.
    NodeSubmitted(NodeEntry),
    /// "Save and use this node", on the node that was reached.
    NodeUsePressed,
    /// "Use the new node", on the entry node that answered with another id.
    NodeNewPressed,
    /// "Keep the saved ID", the cross, the backdrop or Escape of the question.
    NodeKeepPressed,
    /// "Use the new node" in the question, and whether the box that says the
    /// owner told the new id was ticked.
    NodeNewConfirmed {
        /// The box was ticked.
        ticked: bool,
    },
    /// A press in the question about a node that does not have the account.
    NodeWithout(WithoutPress),
    /// A press about the removal of a saved node.
    NodeRemoval(RemovalPress),
    /// "Copy" beside the whole node ID in this box.
    NodeCopyPressed(NodeBox),
    /// "Try again" on the Devices page, after the devices could not be read.
    DevicesRetryPressed,
    /// A press about the name of an own device.
    DeviceName(DeviceNamePress),
    /// "Save" in the dialog of the name of an own device, with the name as
    /// typed.
    DeviceNameSubmitted(LocalNameText),
    /// "Check my paper copy" on the Security and recovery page: the form opens.
    PaperOpenPressed,
    /// "Back" on the form of the paper copy, and "Done" after a match.
    PaperLeft,
    /// Show or Hide on the field of the paper copy.
    PaperRevealToggled,
    /// "Check" on the form of the paper copy. What was typed travels beside the
    /// effect, never in an event.
    PaperSent,
    /// "Change password" on the Security and recovery page: the form opens, or
    /// what came of the last change.
    PasswordOpenPressed,
    /// "Back" on the page of the password. A change that runs goes on.
    PasswordLeft,
    /// Show or Hide on this field of the form.
    PasswordRevealToggled(PasswordField),
    /// "Change password" on the form, with how the two new passwords look. What
    /// was typed travels beside the effect, never in an event.
    PasswordSent(PasswordVerdict),
    /// "Done" after a change, or on the notice of one that is not confirmed.
    PasswordEndRead,
    /// "I think my account was compromised": its page opens.
    CompromisedPressed,
    /// "Back" on that page: the page that opened it.
    CompromisedLeft,
    /// "Edit profile" on the Account page: the form opens.
    ProfileEditPressed,
    /// "Cancel" on the form that edits the profile.
    ProfileCancelled,
    /// "Save" on the form that edits the profile, with the texts as typed.
    ProfileSubmitted(ProfileEntry),
    /// "Try again" on the Account page, after the profile could not be read.
    ProfileRetryPressed,
    /// "Change username" or "Publish my username": the page of the own
    /// username opens.
    UsernamePressed,
    /// "Cancel" on the page of the username.
    UsernameLeft,
    /// "Try again" after the username could not be read.
    UsernameRetryPressed,
    /// The form of the username: the name as typed, and who can find the
    /// person by it, when a choice was made.
    UsernameSubmitted {
        /// The name as typed.
        typed: TypedName,
        /// The choice, or none.
        findable: Option<Findable>,
    },
    /// "Stop publishing" or "Change username" in the question.
    UsernameConfirmed,
    /// The safe answer of a dialog of the username page.
    UsernameDismissed,
    /// A way on from a change that the node refused.
    UsernameWayPressed(WayOn),
    /// A language was chosen on the language page, and the place that keeps
    /// the choice answered: `kept` is whether the write worked.
    LanguageKept {
        /// The language that was chosen.
        language: Language,
        /// The choice was written.
        kept: bool,
    },
    /// A card of the accessibility page was pressed, and the place that keeps
    /// the choice answered: `kept` is whether the write worked.
    SendersKept {
        /// Where a chat names the sender.
        place: SenderPlace,
        /// The choice was written.
        kept: bool,
    },
    /// The switch of the last messages in the chat list was pressed, and the
    /// place that keeps the choice answered: `kept` is whether the write worked.
    PreviewsKept {
        /// The list shows them.
        shown: bool,
        /// The choice was written.
        kept: bool,
    },
}

/// The answer of a port call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortAnswer {
    /// What this device keeps: the answers of `own_person`, of `contacts` and
    /// `chats` from the first page, and of `requests`.
    StoredRead(Box<Kept>),
    /// The answer of `start`.
    Started(Result<StartReport, StartFault>),
    /// The answer of `contacts` from the first page: the rows are replaced.
    ContactsLoaded(Result<ContactPage, ListFault>),
    /// The answer of `contacts` after a cursor: the rows come after the rows
    /// shown.
    MoreContactsLoaded(Result<ContactPage, ListFault>),
    /// The answer of `chats` from the first page: the rows are replaced.
    ChatsLoaded(Result<ChatPage, ListFault>),
    /// The answer of `chats` after a cursor: the rows come after the rows
    /// shown.
    MoreChatsLoaded(Result<ChatPage, ListFault>),
    /// The answer of `own_card`.
    CardLoaded(Result<CardText, CardFault>),
    /// The answer of `search` of the operation `op`.
    Searched {
        /// The operation that asked.
        op: Op,
        /// The accounts found, or why not.
        answer: Result<Vec<Found>, FindFault>,
    },
    /// The answer of `read_card` of the operation `op`.
    CardRead {
        /// The operation that asked.
        op: Op,
        /// The card read, or why not.
        answer: Result<CardFound, PasteFault>,
    },
    /// The answer of `add_found` or `add_card` of the operation `op`.
    Added {
        /// The operation that asked.
        op: Op,
        /// The contact added, or why not.
        answer: Result<AddAnswer, AddFault>,
    },
    /// The answer of `safety_number` of the operation `op` for the contact
    /// `account`.
    NumberLoaded {
        /// The operation that asked.
        op: Op,
        /// The contact asked about.
        account: AccountKey,
        /// The number, or why not.
        answer: Result<SafetyNumber, NumberFault>,
    },
    /// The answer of `verify` of the operation `op` for the contact
    /// `account`: the trust read back.
    Verified {
        /// The operation that asked.
        op: Op,
        /// The contact asked about.
        account: AccountKey,
        /// The trust the account library stores now, or why not.
        answer: Result<Trust, NumberFault>,
    },
    /// The answer of `page`.
    PageLoaded {
        /// The read that asked.
        read: PageRead,
        /// The page, or why not.
        answer: Result<HistorySlice, HistoryFault>,
    },
    /// The answer of the store of a typed text to the contact `to`: the first one
    /// of its `send`.
    TextStored {
        /// The contact.
        to: AccountKey,
        /// The ticket of the send.
        ticket: SendTicket,
        /// The key of the text in the profile, or why it is not there.
        answer: Result<RowKey, StoreFault>,
    },
    /// The answer of a send to the contact `to`.
    Sent {
        /// The contact.
        to: AccountKey,
        /// The ticket of the send: its pending row takes its answer.
        ticket: SendTicket,
        /// What the send came to, or why not.
        answer: Result<SendOutcome, SendFault>,
    },
    /// The answer of `delete_unsent` for a message to the contact `with`.
    UnsentDeleted {
        /// The contact.
        with: AccountKey,
        /// The message.
        row: RowKey,
        /// Whether its text is gone.
        answer: Result<(), DeleteUnsentFault>,
    },
    /// The answer of `delivery` for own messages to the contact `with`.
    DeliveryRead {
        /// The contact.
        with: AccountKey,
        /// Where each message is now.
        rows: Vec<(RowKey, Told)>,
    },
    /// The answer of `mark_shown` for the chat with `with`.
    MarkedShown {
        /// The contact.
        with: AccountKey,
        /// The message the chat was marked up to.
        row: RowKey,
        /// Done, or why nothing changed.
        answer: Result<(), ShownFault>,
    },
    /// The wait `op` of the open chat ([`Shell::spoken_wait`]) is over.
    Waited {
        /// The wait.
        op: Op,
    },
    /// The wait `op` after a held press ([`Shell::held_wait`]) is over.
    HeldOver {
        /// The wait.
        op: Op,
    },
    /// The answer of `contact_devices` of the operation `op`.
    ContactDevicesListed {
        /// The operation that asked.
        op: Op,
        /// The changes, or why not.
        answer: Result<Vec<DeviceLine>, DeviceLinesFault>,
    },
    /// The answer of `end_contact_devices` of the operation `op`.
    ContactDevicesEnded {
        /// The operation that asked.
        op: Op,
        /// Done, or not saved.
        answer: Result<(), NotEnded>,
    },
    /// The wait `op` of the lines about devices ([`Shell::devices_wait`]) is
    /// over.
    DevicesSettled {
        /// The wait.
        op: Op,
    },
    /// The answer of `delete_history` of the operation `op` for the chat with
    /// `with`.
    HistoryDeleted {
        /// The operation that asked.
        op: Op,
        /// The chat.
        with: AccountKey,
        /// Done, or why nothing was removed.
        answer: Result<(), ClearFault>,
    },
    /// The answer of `delete_contact` of the operation `op` for the contact
    /// `with`.
    ContactDeleted {
        /// The operation that asked.
        op: Op,
        /// The contact.
        with: AccountKey,
        /// Done, or why nothing was removed.
        answer: Result<(), DeleteFault>,
    },
    /// The answer of `requests` of the operation `op`.
    RequestsLoaded {
        /// The operation that asked.
        op: Op,
        /// The list, or why not.
        answer: Result<RequestList, ListFault>,
    },
    /// The answer of `accept_request` of the operation `op`.
    RequestAccepted {
        /// The operation that asked.
        op: Op,
        /// The account of the request.
        with: AccountKey,
        /// What it came to, or why nothing was accepted.
        answer: Result<Accepted, AcceptFault>,
    },
    /// The answer of `delete_request` of the operation `op`.
    RequestDeleted {
        /// The operation that asked.
        op: Op,
        /// The account of the request.
        with: AccountKey,
        /// Done, or why nothing was removed.
        answer: Result<(), RequestDeleteFault>,
    },
    /// The answer of `delete_requests` of the operation `op`.
    RequestsDeleted {
        /// The operation that asked.
        op: Op,
        /// What it came to, or why nothing was removed.
        answer: Result<RequestsDeleted, RequestDeleteFault>,
    },
    /// The answer of `request_texts` of the operation `op`.
    RequestTextsLoaded {
        /// The operation that asked.
        op: Op,
        /// The messages of the request, or why not.
        answer: Result<RequestTexts, TextsFault>,
    },
    /// The answer of `refuses_strangers` of the operation `op`.
    StrangersRead {
        /// The operation that asked.
        op: Op,
        /// The setting, or why not.
        answer: Result<bool, StrangersFault>,
    },
    /// The answer of `set_refuse_strangers` of the operation `op`.
    StrangersSet {
        /// The operation that asked.
        op: Op,
        /// Done, or why it was not set.
        answer: Result<(), StrangersFault>,
    },
    /// The answer of `set_alias` of the operation `op` for the contact
    /// `with`.
    AliasSet {
        /// The operation that asked.
        op: Op,
        /// The contact.
        with: AccountKey,
        /// Done, or why the name is as it was.
        answer: Result<(), AliasFault>,
    },
    /// The answer of `clear_alias` of the operation `op` for the
    /// contact `with`.
    AliasCleared {
        /// The operation that asked.
        op: Op,
        /// The contact.
        with: AccountKey,
        /// Done, or why the name is as it was.
        answer: Result<(), AliasFault>,
    },
    /// The answer of `history_space` of the operation `op`.
    SpaceLoaded {
        /// The operation that asked.
        op: Op,
        /// The space and the retention, or why not.
        answer: Result<Space, SpaceFault>,
    },
    /// The answer of `kept_node` of the operation `op`.
    NodeRead {
        /// The operation that asked.
        op: Op,
        /// The entry node, or why not.
        answer: Result<Option<SavedNode>, NodeRefusal>,
        /// The nodes the settings file names, when it could be read.
        listed: Option<Vec<SavedNode>>,
    },
    /// The answer of `reach_node` of the operation `op`, asked of the saved
    /// entry node when the page opened.
    NodeProbed {
        /// The operation that asked.
        op: Op,
        /// The node that answered, or why not.
        answer: Result<ReachedNode, NodeRefusal>,
    },
    /// The answer of `reach_node` of the operation `op`, asked of the node
    /// typed in the form.
    NodeReached {
        /// The operation that asked.
        op: Op,
        /// The node that answered, or why not.
        answer: Result<ReachedNode, NodeRefusal>,
    },
    /// The answer of `name_own_device` of the operation `op`.
    OwnDeviceNamed {
        /// The operation.
        op: Op,
        /// The name that was asked for; `None` removes the one it had.
        name: Option<LocalNameText>,
        /// Whether the name changed.
        answer: Result<(), DeviceNameFault>,
    },
    /// The answer of `own_devices` of the operation `op`.
    DevicesLoaded {
        /// The operation that asked.
        op: Op,
        /// The devices of the account, or why not.
        answer: Result<OwnDevices, DevicesFault>,
    },
    /// The answer of `check_paper_copy` of the operation `op`.
    PaperChecked {
        /// The operation that asked.
        op: Op,
        /// What the check came to, or why it did not run.
        answer: Result<PaperCopy, PaperFault>,
    },
    /// The answer of `change_password` of the operation `op`.
    PasswordAnswered {
        /// The operation that asked.
        op: Op,
        /// How the change ended, or why it was not made.
        answer: Result<PasswordChanged, ChangeFault>,
    },
    /// The answer of `own_profile` of the operation `op`.
    ProfileLoaded {
        /// The operation that asked.
        op: Op,
        /// The profile the account signed last, or why not.
        answer: Result<Option<ProfileView>, ProfileFault>,
    },
    /// The answer of `publish_profile` of the operation `op`.
    ProfilePublished {
        /// The operation that asked.
        op: Op,
        /// The profile as the library keeps it now, or why not.
        answer: Result<ProfileView, ProfileFault>,
    },
    /// The answer of `own_username` of the operation `op`.
    UsernameLoaded {
        /// The operation that asked.
        op: Op,
        /// The username the account library holds, or why not.
        answer: Result<Option<OwnName>, UsernameFault>,
    },
    /// The answer of `write_username` of the operation `op`.
    UsernameWritten {
        /// The operation that asked.
        op: Op,
        /// What came of the change, and what is held after it.
        answer: Written,
    },
    /// The answer of `contact_profile` of the
    /// operation `op` for the contact `account`.
    ContactProfileLoaded {
        /// The operation that asked.
        op: Op,
        /// The contact.
        account: AccountKey,
        /// The profile the library holds, none, or why not.
        answer: Result<Option<ProfileView>, ProfileFault>,
    },
    /// The answer of `account_at` of the operation `op`.
    AccountAsked {
        /// The operation that asked.
        op: Op,
        /// Whether the node has the account.
        answer: AccountAt,
    },
    /// The answer of `save_node` of the operation `op`.
    NodeSaved {
        /// The operation that asked.
        op: Op,
        /// Done, or why the node was not saved.
        answer: Result<(), NodeRefusal>,
        /// The nodes the settings file names after it, when it could be read.
        listed: Option<Vec<SavedNode>>,
    },
    /// The answer of `remove_node` of the operation `op`.
    NodeRemoved {
        /// The operation that asked.
        op: Op,
        /// Done, or why the node is still on the list.
        answer: Result<(), NotRemoved>,
        /// The nodes the settings file names after it, when it could be read.
        listed: Option<Vec<SavedNode>>,
    },
    /// The answer of the pasteboard to the press `op` of a Copy button.
    NodeIdCopied {
        /// The press.
        op: Op,
        /// Done, or not copied.
        answer: Result<(), NotCopied>,
    },
    /// The answer of `lock`: the account is closed.
    Locked,
    /// The answer of `set_keep` of the operation `op`, which set `keep`.
    KeepSet {
        /// The operation that asked.
        op: Op,
        /// What was set.
        keep: Option<KeepNewest>,
        /// Done, or why nothing changed.
        answer: Result<(), KeepFault>,
    },
}

/// What the driver must do after an event was taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEffect {
    /// Nothing.
    None,
    /// Read what this device keeps: the port calls `own_person`, `contacts`,
    /// `chats` and `requests`. No node is asked.
    ReadStored,
    /// Open the account in the chat runtime: the port call `start`.
    Start,
    /// Read the contacts again from the first page, as many rows as `keep`
    /// when the list has so many: the port call `contacts`.
    LoadContacts {
        /// The rows shown now.
        keep: usize,
    },
    /// Read the page of contacts after the cursor: the port call `contacts`.
    LoadMoreContacts(ContactsCursor),
    /// Read the chats again from the first page, as many rows as `keep` when
    /// the list has so many: the port call `chats`.
    LoadChats {
        /// The rows to read.
        keep: usize,
    },
    /// Read the page of chats after the cursor: the port call `chats`.
    LoadMoreChats(ContactsCursor),
    /// Make the own contact card: the port call `own_card`.
    LoadCard,
    /// Search the name: the port call `search`. The answer comes back with
    /// `op`.
    Search {
        /// The operation.
        op: Op,
        /// The name.
        typed: SearchText,
    },
    /// Read the pasted card: the port call `read_card`. The answer comes
    /// back with `op`.
    ReadCard {
        /// The operation.
        op: Op,
        /// The text pasted.
        pasted: PastedCard,
    },
    /// Add the result: the port call `add_found`. The answer comes back with
    /// `op`.
    AddFound {
        /// The operation.
        op: Op,
        /// The account chosen.
        account: AccountKey,
    },
    /// Add the account of the card read: the port call `add_card`. The
    /// answer comes back with `op`.
    AddCard {
        /// The operation.
        op: Op,
        /// The account the card names.
        account: AccountKey,
    },
    /// The add flow leaves an add that was refused for changed keys: the port call
    /// `leave_add`. No answer comes back.
    LeaveAdd,
    /// Compute the safety number: the port call `safety_number`. The answer
    /// comes back with `op`.
    LoadNumber {
        /// The operation.
        op: Op,
        /// The contact.
        account: AccountKey,
    },
    /// Compare the typed number: the port call `verify`. The answer comes
    /// back with `op`.
    Verify {
        /// The operation.
        op: Op,
        /// The contact.
        account: AccountKey,
        /// The number as typed.
        typed: TypedNumber,
    },
    /// Read a page of the history: the port call `page`. The answer comes back
    /// with the read.
    LoadPage(PageRead),
    /// Send a text: the port call `send`, `send_unsent` or `send_again`. The first
    /// answers twice, once the text is stored and once it was sent.
    Send {
        /// The contact.
        to: AccountKey,
        /// The text.
        what: Outgoing,
        /// The ticket of the send, handed back with its answer.
        ticket: SendTicket,
    },
    /// Delete a message that was not sent: the port call `delete_unsent`.
    DeleteUnsent {
        /// The contact it is for.
        with: AccountKey,
        /// The message.
        row: RowKey,
    },
    /// Read where own messages that just came into view are: the port call
    /// `delivery`. A delivery event of the runtime may come before the line
    /// of its message; this read catches what it said.
    ReadDelivery {
        /// The contact.
        with: AccountKey,
        /// The messages whose state can still change.
        rows: Vec<RowKey>,
    },
    /// Mark a chat as shown on this device: the port call `mark_shown`.
    MarkShown {
        /// The contact.
        with: AccountKey,
        /// The newest message that was shown.
        row: RowKey,
    },
    /// List the changes of the devices of a contact: the port call
    /// `contact_devices`. The answer comes back with `op`.
    ListContactDevices {
        /// The operation.
        op: Op,
        /// The contact.
        with: AccountKey,
    },
    /// End a change of the devices of a contact, which the person saw: the port
    /// call `end_contact_devices`. The answer comes back with `op`.
    EndContactDevices {
        /// The operation.
        op: Op,
        /// The number the line was drawn with.
        line: DeviceLineId,
    },
    /// Delete the history of a chat: the port call `delete_history`. The
    /// answer comes back with `op`.
    DeleteHistory {
        /// The operation.
        op: Op,
        /// The chat.
        with: AccountKey,
    },
    /// Delete a contact: the port call `delete_contact`. The answer comes back
    /// with `op`.
    DeleteContact {
        /// The operation.
        op: Op,
        /// The contact.
        with: AccountKey,
    },
    /// Read the message requests: the port call `requests`. The answer comes
    /// back with `op`.
    LoadRequests {
        /// The operation.
        op: Op,
    },
    /// Accept a request: the port call `accept_request`. The answer comes back
    /// with `op`.
    AcceptRequest {
        /// The operation.
        op: Op,
        /// The request the person was asked about.
        request: RequestKey,
    },
    /// Delete a request: the port call `delete_request`. The answer comes back
    /// with `op`.
    DeleteRequest {
        /// The operation.
        op: Op,
        /// The request the person was asked about.
        request: RequestKey,
    },
    /// Delete many requests: the port call `delete_requests`. The answer comes
    /// back with `op`.
    DeleteRequests {
        /// The operation.
        op: Op,
        /// The requests the person was asked about.
        requests: RequestSet,
    },
    /// Read the messages of a request: the port call `request_texts`. The
    /// answer comes back with `op`.
    LoadRequestTexts {
        /// The operation.
        op: Op,
        /// The request.
        request: RequestKey,
    },
    /// Read the setting that refuses strangers: the port call
    /// `refuses_strangers`. The answer comes back with `op`.
    ReadStrangers {
        /// The operation.
        op: Op,
    },
    /// Set the setting that refuses strangers: the port call
    /// `set_refuse_strangers`. The answer comes back with `op`.
    SetStrangers {
        /// The operation.
        op: Op,
        /// The first messages of strangers are refused.
        on: bool,
    },
    /// Alias a contact: the port call `set_alias`. The answer comes back
    /// with `op`.
    SetAlias {
        /// The operation.
        op: Op,
        /// The contact.
        with: AccountKey,
        /// The alias, without the spaces around it.
        name: LocalNameText,
    },
    /// Remove the alias of a contact: the port call
    /// `clear_alias`. The answer comes back with `op`.
    ClearAlias {
        /// The operation.
        op: Op,
        /// The contact.
        with: AccountKey,
    },
    /// Read how full the history is and the retention: the port call
    /// `history_space`. The answer comes back with `op`.
    LoadSpace {
        /// The operation.
        op: Op,
    },
    /// Set the retention: the port call `set_keep`. The answer comes back
    /// with `op`.
    SetKeep {
        /// The operation.
        op: Op,
        /// The setting: `None` keeps every message.
        keep: Option<KeepNewest>,
    },
    /// Read the node of the account, the entry node: the port call `kept_node`.
    ReadNode {
        /// The operation.
        op: Op,
    },
    /// Ask the saved entry node for its id: the port call `reach_node`. The
    /// answer comes back with `op`.
    ProbeNode {
        /// The operation.
        op: Op,
        /// The saved node, whose id the answer must prove.
        node: SavedNode,
    },
    /// Reach the node typed in the form: the port call `reach_node`. The
    /// answer comes back with `op`.
    ReachNode {
        /// The operation.
        op: Op,
        /// What the person typed.
        entry: NodeEntry,
        /// The saved entry node, when the page knows it: a node at its name
        /// and port must prove its id.
        kept: Option<SavedNode>,
    },
    /// Save the node that was reached: the port calls `save_node` and
    /// `keep_node`. The answer comes back with `op`.
    SaveNode {
        /// The operation.
        op: Op,
        /// The node the person was shown.
        node: ReachedNode,
    },
    /// Ask the node that was reached whether it has the account, before it is
    /// saved: the port call `account_at`. The answer comes back with `op`.
    AskAccount {
        /// The operation.
        op: Op,
        /// The node the person was shown.
        node: ReachedNode,
    },
    /// Take a node off the list of the settings file: the port calls `kept_node`
    /// and `remove_node`. The answer comes back with `op`.
    RemoveNode {
        /// The operation.
        op: Op,
        /// The node of the question.
        node: SavedNode,
    },
    /// Copy the node ID to the pasteboard. The answer comes back with `op`.
    CopyNodeId {
        /// The press.
        op: Op,
        /// The ID on screen.
        id: NodeId,
    },
    /// Read the devices of the account: the port call `own_devices`. The
    /// answer comes back with `op`.
    LoadDevices {
        /// The operation.
        op: Op,
    },
    /// Name an own device: the port call `name_own_device`. The answer comes back
    /// with `op`.
    NameOwnDevice {
        /// The operation.
        op: Op,
        /// The device.
        device: OwnDeviceId,
        /// The name, without the spaces around it; `None` removes the one it has.
        name: Option<LocalNameText>,
    },
    /// Check the paper copy: the port call `check_paper_copy`, with the typed
    /// seed that travels beside this effect. The answer comes back with `op`.
    CheckPaperCopy {
        /// The operation.
        op: Op,
    },
    /// Change the password: the port call `change_password`, with the two
    /// passwords that travel beside this effect. The answer comes back with
    /// `op`.
    ChangePassword {
        /// The operation.
        op: Op,
    },
    /// Read the own profile: the port call `own_profile`. The answer comes
    /// back with `op`.
    LoadProfile {
        /// The operation.
        op: Op,
    },
    /// Publish the next version of the own profile: the port call
    /// `publish_profile`. The answer comes back with `op`.
    PublishProfile {
        /// The operation.
        op: Op,
        /// What the person typed.
        entry: ProfileEntry,
    },
    /// Read the own username: the port call `own_username`. The answer comes
    /// back with `op`.
    LoadUsername {
        /// The operation.
        op: Op,
    },
    /// Change the own username: the port call `write_username`. The answer
    /// comes back with `op`.
    WriteUsername {
        /// The operation.
        op: Op,
        /// The change.
        write: UsernameWrite,
    },
    /// Read the profile of a contact: the port call `contact_profile`. The
    /// answer comes back with `op`.
    LoadContactProfile {
        /// The operation.
        op: Op,
        /// The contact.
        account: AccountKey,
    },
    /// Lock the app: the port call `lock`.
    Lock,
    /// The account is closed and the shell is the one of a new window: the
    /// window goes back to the unlock screen. The driver has nothing more to
    /// do.
    ReturnToUnlock {
        /// A message the person had not sent was dropped with the lock.
        draft_dropped: bool,
        /// A send had no answer at the press of the lock, or one that does not
        /// say whether its message went out.
        send_unanswered: bool,
        /// This device was removed from the account.
        removed: bool,
        /// Which password opens the account now.
        password: PasswordDoubt,
        /// The own display name, cut short, for the unlock screen.
        own_name: Option<ContactName>,
    },
}

/// What [`Shell::apply`] did with an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The event was taken. The driver performs the effect.
    Moved(ShellEffect),
    /// The event was refused. Nothing changed.
    Refused(Refusal),
}

/// Why an event was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The shell waits for the answer of the same call.
    Busy,
    /// The shell is in no state that takes this event: an answer nobody waits
    /// for, or a press its screen does not offer now.
    Unexpected,
    /// The form was submitted with nothing in it.
    Empty,
    /// A verified contact whose keys changed: sending is paused, nothing is
    /// asked of the port.
    Paused,
    /// The history cannot be read on this device: sending is off.
    Off,
}

/// The next state and the effect, or why not.
type Step = Result<(Shell, ShellEffect), Refusal>;

impl Shell {
    /// The shell as the window first shows it: the account opens.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            link: Link::Opening,
            stored: Stored::Reading,
            me: None,
            contacts: Contacts::empty(),
            chats: Chats::empty(),
            names: Names::unread(),
            name_note: None,
            marks: Marks::new(),
            requests: Requests::unread(),
            main: Main::Home,
            add: None,
            card: OwnCard::Idle,
            unnamed: Vec::new(),
            cuts: Cuts::new(),
            sent_again: BTreeMap::new(),
            composers: BTreeMap::new(),
            pending: BTreeMap::new(),
            not_deleted: BTreeMap::new(),
            local: BTreeMap::new(),
            unsaved: Unsaved::none(),
            next_local: 0,
            openings: 0,
            next_ticket: 0,
            next_op: 0,
            erase: None,
            removal: None,
            request_ask: None,
            alias: None,
            unalias: Unalias::Idle,
            deleted: None,
            settings: None,
            retention: Retention::new(),
            strangers: Strangers::unread(),
            previews: StoredChoice::new(true),
            senders: StoredChoice::new(SenderPlace::DEFAULT),
            nodes: NodesPage::closed(),
            node_copy: None,
            over_page: OverPage::NOTHING,
            devices: DevicesPage::Closed,
            device_naming: DeviceNaming::Idle,
            security: SecurityPage::Overview,
            password: PasswordPage::new(),
            own_node: OwnNode::new(),
            without_account: None,
            active_devices: ActiveDevices::new(),
            profile: ProfilePage::closed(),
            username: UsernamePage::closed(),
            account_number: None,
            locking: false,
            dropped: Dropped::NOTHING,
            removed: false,
            own_name: None,
        }
    }

    /// This shell with the account number the first run gave it.
    #[must_use]
    pub fn with_account_number(self, number: Option<AccountNumber>) -> Self {
        Self {
            account_number: number,
            ..self
        }
    }

    /// This shell with the username typed when the account was made, which the
    /// page of the username offers while none is published.
    #[must_use]
    pub fn with_typed_username(mut self, typed: Option<TypedName>) -> Self {
        self.username.offered = typed;
        self
    }

    /// This shell with the choice about the last messages of the chat list that
    /// the device keeps.
    #[must_use]
    pub fn with_previews(self, shown: bool) -> Self {
        Self {
            previews: StoredChoice::new(shown),
            ..self
        }
    }

    /// This shell with the choice `place` of where a chat names the sender, as
    /// the device keeps it.
    #[must_use]
    pub fn with_senders(self, place: SenderPlace) -> Self {
        Self {
            senders: StoredChoice::new(place),
            ..self
        }
    }

    /// Whether the app sends a message that waits for the contact of `row` again
    /// by itself: its retries run, and sending to the contact is not paused.
    #[must_use]
    pub fn app_retries(&self, row: &ContactLine) -> bool {
        self.link.sends_again() && row.trust != Trust::KeysChangedVerified
    }

    /// What the driver performs when the shell is first drawn.
    #[must_use]
    pub const fn first_effect() -> ShellEffect {
        ShellEffect::ReadStored
    }

    /// What the main pane shows.
    #[must_use]
    pub const fn main(&self) -> &Main {
        &self.main
    }

    /// Whether the account is being locked: the shell shows nothing of it.
    #[must_use]
    pub const fn is_locking(&self) -> bool {
        self.locking
    }

    /// Takes an event. The only way the state changes. On
    /// [`Outcome::Refused`] the state is as before.
    pub fn apply(&mut self, event: ShellEvent) -> Outcome {
        match self.step(event) {
            Ok((next, effect)) => {
                let next = next
                    .with_news_spoken(self)
                    .with_name_note()
                    .with_devices_settled(self);
                let (mut next, effect) = next.with_next_task(effect);
                next.drop_stale_node_copy();
                *self = next;
                Outcome::Moved(effect)
            }
            Err(refusal) => Outcome::Refused(refusal),
        }
    }

    /// This shell and `effect`, or the one background task to start when the event
    /// asked for nothing. The order here is the order of the tasks: the first that
    /// is due starts, and the others stay due for the next event. When a task is
    /// due is a rule of its module.
    fn with_next_task(self, effect: ShellEffect) -> (Self, ShellEffect) {
        if effect != ShellEffect::None {
            return (self, effect);
        }
        self.due_mark()
            .or_else(|| self.due_chats())
            .or_else(|| self.due_strangers())
            .or_else(|| self.due_card())
            .or_else(|| self.due_request_texts())
            .or_else(|| self.due_devices())
            .unwrap_or((self, effect))
    }

    /// The next state for `event`, or why the event is refused.
    fn step(&self, event: ShellEvent) -> Step {
        if self.locking {
            return lock::closing(self, &event);
        }
        match event {
            ShellEvent::User(event @ UserEvent::MorePressed(_)) => self.on_user(event),
            // Any other press ends what the page says of the last one.
            ShellEvent::User(event) => self
                .on_user(event)
                .map(|(next, effect)| (next.quiet(), effect)),
            ShellEvent::Port(answer) => self.on_answer(answer),
            ShellEvent::Runtime(event) => self.on_runtime(event),
            ShellEvent::End { place, in_view } => end::seen(self, place, in_view),
            ShellEvent::Field { with, form, empty } => pending::field(self, with, form, empty),
            ShellEvent::OverPage(over_page) => Ok((self.under(over_page), ShellEffect::None)),
        }
    }

    /// This shell under what the notices draw as `over_page`.
    fn under(&self, over_page: OverPage) -> Self {
        Self {
            over_page,
            ..self.clone()
        }
    }

    /// A press of the person.
    fn on_user(&self, event: UserEvent) -> Step {
        // A press takes the answer of an earlier Copy away.
        self.without_node_copy().on_press(event)
    }

    /// The press `event`, on a shell that takes presses.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per press and no wildcard, so a press added to the closed set is not taken until it is listed here"
    )]
    fn on_press(&self, event: UserEvent) -> Step {
        match event {
            UserEvent::RetryStartPressed => link::retry(self),
            UserEvent::HomePressed => Ok((self.at_home(), ShellEffect::None)),
            UserEvent::ContactPressed(account) => details::open(self, account),
            UserEvent::MoreContactsPressed => contacts::more(self),
            UserEvent::ChatPressed(account) => conversation::open(self, account),
            UserEvent::DetailsPressed => conversation::details(self),
            UserEvent::SendMessagePressed => conversation::send_message(self),
            UserEvent::OlderPressed => conversation::older(self),
            UserEvent::MorePressed(message) => cut::more(self, message),
            UserEvent::NewestPressed => end::newest(self),
            UserEvent::DeviceLineSeen(line) => contact_devices::got_it(self, line),
            UserEvent::SendSubmitted { to, text } => pending::submit(self, to, &text),
            UserEvent::RetryPressed(row) => delivery::retry(self, row),
            UserEvent::RetryPendingPressed(ticket) => pending::retry_pending(self, ticket),
            UserEvent::RetryUnsentPressed(row) => unsent::retry(self, row),
            UserEvent::DeleteUnsentPressed(row) => unsent::delete(self, row),
            UserEvent::AddPressed => add::open(self),
            UserEvent::WayPressed(way) => add::way(self, way),
            UserEvent::SearchSubmitted(typed) => add::search(self, &typed),
            UserEvent::ResultPressed(account) => add::choose(self, account),
            UserEvent::BackPressed => add::back(self),
            UserEvent::AddConfirmed => name_note::pressed(self, add::confirm(self)),
            UserEvent::CardSubmitted(pasted) => add::paste(self, &pasted),
            UserEvent::CloseAddPressed => add::close(self),
            UserEvent::CardCopied => card::copied(self),
            UserEvent::RetryCardPressed => card::retry(self),
            UserEvent::ComparePressed => verify::open(self),
            UserEvent::NumberSubmitted(typed) => verify::submit(self, &typed),
            UserEvent::CompareCancelled => verify::cancel(self),
            UserEvent::EraseThisPressed => erase::ask_open(self),
            UserEvent::ErasePickPressed => erase::choose(self),
            UserEvent::EraseChatPicked(account) => erase::picked(self, account),
            UserEvent::EraseCancelled => erase::cancel(self),
            UserEvent::EraseConfirmed => name_note::pressed(self, erase::confirm(self)),
            UserEvent::DeletePressed => removal::ask(self),
            UserEvent::DeleteCancelled => removal::cancel(self),
            UserEvent::DeleteConfirmed => name_note::pressed(self, removal::confirm(self)),
            UserEvent::RequestsPressed => requests::open(self),
            UserEvent::RequestsRetryPressed => requests::retry(self),
            UserEvent::RequestPressed(account) => requests::choose(self, account),
            UserEvent::RequestAcceptPressed => requests::ask_accept(self),
            UserEvent::RequestDeletePressed => requests::ask_delete(self),
            UserEvent::RequestTextsRetryPressed => requests::texts::retry(self),
            UserEvent::RequestDeleteAllPressed => requests::ask_delete_all(self),
            UserEvent::RequestDeleteUnreadablePressed => requests::ask_delete_unreadable(self),
            UserEvent::RequestCancelled => requests::cancel(self),
            UserEvent::RequestConfirmed => name_note::pressed(self, requests::confirm(self)),
            UserEvent::AliasPressed => alias::ask(self),
            UserEvent::AliasCancelled => alias::cancel(self),
            UserEvent::RemoveAliasPressed => alias::unalias(self),
            UserEvent::AliasSubmitted(typed) => alias::submit(self, &typed),
            UserEvent::SettingsPressed => settings::open(self),
            UserEvent::StrangersSwitched => strangers::switch(self),
            UserEvent::StrangersChosen(on) => strangers::choose(self, on),
            UserEvent::SettingsClosed => settings::close(self),
            UserEvent::KeepSubmitted { choice, typed } => keep::submit(self, choice, &typed),
            UserEvent::KeepConfirmed => keep::confirm(self),
            UserEvent::KeepCancelled => keep::cancel(self),
            UserEvent::LockPressed => Ok(lock::press(self)),
            UserEvent::SettingsPagePressed(page) => settings::show(self, page),
            UserEvent::NodesPressed => own_node::to_nodes(self),
            UserEvent::NodeChangePressed => nodes::change(self),
            UserEvent::NodeLeft => nodes::leave(self),
            UserEvent::NodeSubmitted(entry) => nodes::submit(self, entry),
            UserEvent::NodeUsePressed => nodes::use_node(self),
            UserEvent::NodeNewPressed => nodes::ask_new(self),
            UserEvent::NodeKeepPressed => nodes::keep_saved(self),
            UserEvent::NodeNewConfirmed { ticked } => nodes::confirm_new(self, ticked),
            UserEvent::NodeWithout(press) => nodes::press_without(self, press),
            UserEvent::NodeRemoval(press) => nodes::press_removal(self, press),
            UserEvent::NodeCopyPressed(place) => node_copy::press(self, place),
            UserEvent::DevicesRetryPressed => devices::retry(self),
            UserEvent::DeviceName(press) => device_name::pressed(self, press),
            UserEvent::DeviceNameSubmitted(typed) => device_name::submit(self, &typed),
            UserEvent::PaperOpenPressed => security::open(self),
            UserEvent::PaperLeft => security::leave(self),
            UserEvent::PaperRevealToggled => security::reveal(self),
            UserEvent::PaperSent => security::submit(self),
            UserEvent::PasswordOpenPressed => password::open(self),
            UserEvent::PasswordLeft => password::leave(self),
            UserEvent::PasswordRevealToggled(field) => password::reveal(self, field),
            UserEvent::PasswordSent(verdict) => password::submit(self, verdict),
            UserEvent::PasswordEndRead => password::end_read(self),
            UserEvent::CompromisedPressed => security::open_compromised(self),
            UserEvent::CompromisedLeft => security::leave_compromised(self),
            UserEvent::ProfileEditPressed => profile::edit(self),
            UserEvent::ProfileCancelled => profile::cancel(self),
            UserEvent::ProfileSubmitted(entry) => profile::submit(self, &entry),
            UserEvent::ProfileRetryPressed => profile::retry(self),
            UserEvent::UsernamePressed => username::open(self),
            UserEvent::UsernameLeft => username::leave(self),
            UserEvent::UsernameRetryPressed => username::retry(self),
            UserEvent::UsernameSubmitted { typed, findable } => {
                username::submit(self, typed, findable)
            }
            UserEvent::UsernameConfirmed => username::confirm(self),
            UserEvent::UsernameDismissed => username::dismiss(self),
            UserEvent::UsernameWayPressed(way) => username::way_on(self, way),
            UserEvent::LanguageKept { language, kept } => language::kept(self, language, kept),
            UserEvent::PreviewsKept { shown, kept } => {
                stored_choice::kept(self, Page::Privacy, |next| &mut next.previews, shown, kept)
            }
            UserEvent::SendersKept { place, kept } => stored_choice::kept(
                self,
                Page::Accessibility,
                |next| &mut next.senders,
                place,
                kept,
            ),
        }
    }

    /// This shell on its first pane.
    fn at_home(&self) -> Self {
        Self {
            main: Main::Home,
            ..self.clone()
        }
    }

    /// The answer of a port call.
    fn on_answer(&self, answer: PortAnswer) -> Step {
        match answer {
            PortAnswer::StoredRead(kept) => Ok(stored::read(self, *kept)),
            PortAnswer::Started(answer) => link::started(self, answer),
            PortAnswer::ContactsLoaded(answer) => Ok(contacts::loaded(self, answer)),
            PortAnswer::MoreContactsLoaded(answer) => Ok(contacts::more_loaded(self, answer)),
            PortAnswer::ChatsLoaded(answer) => Ok((chats::loaded(self, answer), ShellEffect::None)),
            PortAnswer::MoreChatsLoaded(answer) => {
                Ok((chats::more_loaded(self, answer), ShellEffect::None))
            }
            PortAnswer::CardLoaded(answer) => card::loaded(self, answer),
            PortAnswer::Searched { op, answer } => add::searched(self, op, answer),
            PortAnswer::CardRead { op, answer } => add::card_read(self, op, answer),
            PortAnswer::Added { op, answer } => add::added(self, op, answer),
            PortAnswer::NumberLoaded {
                op,
                account,
                answer,
            } => details::number_loaded(self, op, account, answer),
            PortAnswer::Verified {
                op,
                account,
                answer,
            } => verify::answered(self, op, account, answer),
            PortAnswer::PageLoaded { read, answer } => {
                conversation::page_loaded(self, read, answer)
            }
            PortAnswer::TextStored { to, ticket, answer } => {
                pending::text_stored(self, to, ticket, answer)
            }
            PortAnswer::Sent { to, ticket, answer } => delivery::sent(self, to, ticket, answer),
            PortAnswer::UnsentDeleted { with, row, answer } => {
                unsent::deleted(self, with, row, answer)
            }
            PortAnswer::DeliveryRead { with, rows } => Ok(delivery::read(self, with, &rows)),
            PortAnswer::MarkedShown { with, row, answer } => {
                shown::answered(self, with, row, answer)
            }
            PortAnswer::Waited { op } => spoken::waited(self, op),
            PortAnswer::HeldOver { op } => name_note::waited(self, op),
            PortAnswer::ContactDevicesListed { op, answer } => {
                contact_devices::listed(self, op, answer)
            }
            PortAnswer::ContactDevicesEnded { op, answer } => {
                contact_devices::ended(self, op, answer)
            }
            PortAnswer::DevicesSettled { op } => contact_devices::settled(self, op),
            PortAnswer::HistoryDeleted { op, with, answer } => {
                erase::deleted(self, op, with, answer)
            }
            PortAnswer::ContactDeleted { op, with, answer } => {
                removal::deleted(self, op, with, answer)
            }
            PortAnswer::RequestsLoaded { op, answer } => requests::loaded(self, op, answer),
            PortAnswer::RequestAccepted { op, with, answer } => {
                requests::accepted(self, op, with, answer)
            }
            PortAnswer::RequestDeleted { op, with, answer } => {
                requests::deleted(self, op, with, answer)
            }
            PortAnswer::RequestsDeleted { op, answer } => requests::many_deleted(self, op, answer),
            PortAnswer::RequestTextsLoaded { op, answer } => {
                requests::texts::loaded(self, op, answer)
            }
            PortAnswer::StrangersRead { op, answer } => strangers::read(self, op, answer),
            PortAnswer::StrangersSet { op, answer } => strangers::set(self, op, answer),
            PortAnswer::AliasSet { op, with, answer } => alias::aliased(self, op, with, answer),
            PortAnswer::AliasCleared { op, with, answer } => alias::removed(self, op, with, answer),
            PortAnswer::SpaceLoaded { op, answer } => keep::space_loaded(self, op, answer),
            PortAnswer::KeepSet { op, keep, answer } => keep::saved(self, op, keep, answer),
            PortAnswer::NodeRead { op, answer, listed } => nodes::read(self, op, answer, listed),
            PortAnswer::NodeProbed { op, answer } => nodes::probed(self, op, answer),
            PortAnswer::NodeReached { op, answer } => nodes::reached(self, op, answer),
            PortAnswer::DevicesLoaded { op, answer } => devices::loaded(self, op, answer),
            PortAnswer::OwnDeviceNamed { op, name, answer } => {
                device_name::named(self, op, name, answer)
            }
            PortAnswer::PaperChecked { op, answer } => security::checked(self, op, answer),
            PortAnswer::PasswordAnswered { op, answer } => password::answered(self, op, answer),
            PortAnswer::ProfileLoaded { op, answer } => profile::loaded(self, op, answer),
            PortAnswer::ProfilePublished { op, answer } => profile::published(self, op, answer),
            PortAnswer::UsernameLoaded { op, answer } => username::loaded(self, op, answer),
            PortAnswer::UsernameWritten { op, answer } => username::written(self, op, answer),
            PortAnswer::ContactProfileLoaded {
                op,
                account,
                answer,
            } => details::profile_loaded(self, op, account, answer),
            PortAnswer::AccountAsked { op, answer } => nodes::account_asked(self, op, answer),
            PortAnswer::NodeSaved { op, answer, listed } => nodes::saved(self, op, answer, listed),
            PortAnswer::NodeRemoved { op, answer, listed } => {
                nodes::removed(self, op, answer, listed)
            }
            PortAnswer::NodeIdCopied { op, answer } => node_copy::answered(self, op, answer),
            PortAnswer::Locked => Err(Refusal::Unexpected),
        }
    }

    /// An event of the chat runtime.
    fn on_runtime(&self, event: ChatEvent) -> Step {
        match event {
            ChatEvent::Link(state) => link::changed(self, state),
            ChatEvent::Opened(answer) => link::opened(self, answer),
            ChatEvent::Received { from } => Ok(conversation::received(self, from)),
            ChatEvent::ReceivedNotSaved { from, why, text } => {
                Ok(conversation::received_not_saved(self, from, why, text))
            }
            ChatEvent::Delivery { with, row, told } => Ok(delivery::changed(self, with, row, told)),
            ChatEvent::OwnNode {
                node,
                name_and_port,
                answer,
            } => own_node::reported(self, node, name_and_port, answer),
            ChatEvent::AccountAtOwnNode { node, says } => node_account::reported(self, node, says),
            ChatEvent::UsernameChanged => Ok(username::changed(self)),
            ChatEvent::RemovalWaits(waits) => Ok(devices::waits_changed(self, &waits)),
            ChatEvent::RequestsChanged { from } => requests::changed(self, from),
            ChatEvent::ContactsChanged => Ok(self.clone().reloading()),
            ChatEvent::ContactDevicesChanged => {
                Ok((contact_devices::woken(self), ShellEffect::None))
            }
            ChatEvent::NamesChanged(known) => Ok((self.with_names(known), ShellEffect::None)),
            ChatEvent::Unnamed { text } => Ok((self.with_unnamed(text), ShellEffect::None)),
        }
    }

    /// This state with the names `known`, unless it has newer ones.
    fn with_names(&self, known: Arc<KnownNames>) -> Self {
        let mut next = self.clone();
        next.names = next.names.or_newer(known);
        next
    }

    /// This state with `text` kept as the newest unnamed message.
    fn with_unnamed(&self, text: MessageText) -> Self {
        let mut next = self.clone();
        let number = next.take_local();
        next.unnamed.push(LocalLine { number, text });
        let extra = next.unnamed.len().saturating_sub(UNNAMED_KEPT);
        let gone: Vec<u64> = next
            .unnamed
            .drain(..extra)
            .map(|line| line.number)
            .collect();
        next.cuts
            .keep(|one| !matches!(one, MessageKey::Session(number) if gone.contains(&number)));
        next
    }

    /// This state with the contacts read again, and the chats after them. One
    /// read of the contacts runs at a time: while one runs, the next is queued,
    /// and the answer of the one that runs is dropped, since it may have
    /// started before what changed the list.
    fn reloading(mut self) -> (Self, ShellEffect) {
        if self.contacts.loading {
            self.contacts.again = true;
            return (self, ShellEffect::None);
        }
        self.contacts.loading = true;
        let keep = self.contacts.rows.len();
        (self, ShellEffect::LoadContacts { keep })
    }
}

impl Default for Shell {
    fn default() -> Self {
        Self::new()
    }
}
