// SPDX-License-Identifier: AGPL-3.0-only
//! The app after the first run: the shell around every chat screen.
//!
//! [`Shell`] holds what the shell shows: the link to the node, the person who
//! uses this device, the contacts of the side column, the main pane, the add
//! flow over it, the own contact card, the messages from senders this device
//! cannot name yet, the two ways to free space when the history is full:
//! deleting the history of a chat, and the settings page that says how many
//! messages each chat keeps, and the deletion of a contact. [`Shell::apply`]
//! is the one way it changes. An event is a press of the person, an answer of
//! the chat port, or an event of the chat runtime; what it asks the driver to
//! do next is a [`ShellEffect`].
//!
//! A refused event changes nothing. A control the client does not build yet
//! never reaches the model: the screen draws its marker and the control does
//! nothing.
//!
//! Trust is never decided here: a contact is shown as verified only when an
//! answer of the port says so.

use std::collections::BTreeMap;

use crate::port::chat::{
    AccountKey, AddFault, Added, AliasFault, CardFault, CardFound, CardText, ChatEvent,
    ContactPage, ContactsCursor, DeleteFault, Delivery, FindFault, Found, HistoryFault,
    HistoryPosition, HistorySlice, ListFault, LocalNameText, Me, MessageText, NumberFault,
    PasteFault, PastedCard, SafetyNumber, SearchText, SendFault, SendOutcome, SendRef, StartFault,
    StartReport, Trust, TypedNumber,
};
use crate::port::devices::{DeviceRow, DevicesFault};
use crate::port::first_run::{AccountNumber, NodeEntry, NodeRefusal, ReachedNode, SavedNode};
use crate::port::profile::{ProfileEntry, ProfileFault, ProfileView};
use crate::port::space::{ClearFault, KeepFault, KeepNewest, Space, SpaceFault};
use crate::text::Language;

pub mod account;
pub mod add;
pub mod alias;
pub mod card;
pub mod contacts;
pub mod conversation;
pub mod delivery;
pub mod details;
pub mod devices;
pub mod erase;
pub mod full;
pub mod keep;
pub mod language;
pub mod link;
pub mod lock;
pub mod nodes;
pub mod op;
pub mod own_node;
pub mod pending;
pub mod profile;
pub mod qr;
pub mod removal;
pub mod strings;
pub mod time;
pub mod verify;

#[cfg(test)]
mod tests;

pub use add::{AddFlow, AddPhase, AddStep, Way};
pub use alias::{Alias, Unalias};
pub use card::OwnCard;
pub use contacts::{Contacts, REQUEST_CAP};
pub use conversation::{Conversation, Gate, LocalLine};
pub use delivery::{RunSend, Sends};
pub use details::{ContactProfile, Details, Number};
pub use devices::{ActiveDevices, DevicesPage};
pub use erase::Erase;
pub use full::Full;
pub use keep::{Choice, Form, KeepPage, Read, Save};
pub use language::{Note as LanguageNote, Page};
pub use link::Link;
pub use nodes::{Check as NodeCheck, Entry as NodeEntryState, NodesPage, UseNew};
pub use op::Op;
pub use own_node::OwnNode;
pub use pending::{Composer, ComposerPhase, Origin, Pending, SendTicket};
pub use profile::{EditState, ProfilePage, ProfileRead};
pub use qr::{Qr, QrMatrix};
pub use removal::Removal;
pub use verify::Check;

/// The number of messages from unnamed senders the shell keeps: the newest.
pub const UNNAMED_KEPT: usize = 20;

/// The number of messages this device could not store that the shell keeps
/// for each contact: the newest.
pub const LOCAL_KEPT: usize = 50;

/// The state of the shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shell {
    /// The link to the node.
    pub link: Link,
    /// The person who uses this device, once the account opened.
    pub me: Option<Me>,
    /// The contacts of the side column.
    pub contacts: Contacts,
    /// What the main pane shows.
    pub main: Main,
    /// The add flow, when it is open over the main pane.
    pub add: Option<AddFlow>,
    /// The own contact card, once asked for.
    pub card: OwnCard,
    /// Messages from senders this device cannot name yet, oldest first. They
    /// are kept for this session only, at most [`UNNAMED_KEPT`].
    pub unnamed: Vec<MessageText>,
    /// The sends of this run, by contact and place, kept across a switch of
    /// the conversation.
    pub sends: Sends,
    /// The composer of each contact, kept across a switch of the
    /// conversation, with why the last text was refused before it was sent.
    pub composers: BTreeMap<AccountKey, Composer>,
    /// The own messages sent from this window whose answer has not come, or
    /// that were refused, by contact, in the order of the sends; kept across
    /// a switch of the conversation.
    pub pending: BTreeMap<AccountKey, Vec<Pending>>,
    /// Messages sent or received in this session that this device could not
    /// store, by contact, oldest first, at most [`LOCAL_KEPT`] each. They are
    /// kept whatever conversation is open.
    pub local: BTreeMap<AccountKey, Vec<LocalLine>>,
    /// Sends of this run that were stored at a place the answer could not
    /// say, by contact, oldest first: the next newest page read of that
    /// contact gives each the newest own row no send of this run holds.
    pub unplaced: BTreeMap<AccountKey, Vec<RunSend>>,
    /// The ticket the next send takes.
    pub next_ticket: u64,
    /// The number the next operation takes: a search, a card read, an add, a
    /// safety-number read, a comparison, a deletion of a history or of a contact,
    /// a read of the space or a save of the retention.
    pub next_op: u64,
    /// The deletion of the history of a chat, as a dialog over the shell.
    pub erase: Option<Erase>,
    /// The deletion of a contact, as a dialog over the shell.
    pub removal: Option<Removal>,
    /// The alias of a contact, as a dialog over the shell.
    pub alias: Option<Alias>,
    /// The removal of the alias of the contact of the details.
    pub unalias: Unalias,
    /// The chat whose history was deleted last: its empty conversation says
    /// so.
    pub deleted: Option<AccountKey>,
    /// The settings page, over the whole shell.
    pub settings: Option<KeepPage>,
    /// The Nodes page of the settings: what it shows while it is open.
    pub nodes: NodesPage,
    /// The Devices page of the settings: what it shows while it is open.
    pub devices: DevicesPage,
    /// Whether another node answers at the address of the own saved node: the
    /// banner of every screen.
    pub own_node: OwnNode,
    /// Whether the account has two or more active devices, for the
    /// conversations.
    pub active_devices: ActiveDevices,
    /// The own profile of the Account page: what it shows while it is open.
    pub profile: ProfilePage,
    /// The account number the first run gave this shell, for the Account page:
    /// `None` when the first run kept none.
    pub account_number: Option<AccountNumber>,
    /// The account is being locked: every press is refused until the answer.
    pub locking: bool,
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
    /// "Try again" under the own message at this place.
    RetryPressed(HistoryPosition),
    /// "Try again" under the own message of this send that was not sent.
    RetryPendingPressed(SendTicket),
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
    /// "Try again" on the Devices page, after the devices could not be read.
    DevicesRetryPressed,
    /// "Edit profile" on the Account page: the form opens.
    ProfileEditPressed,
    /// "Cancel" on the form that edits the profile.
    ProfileCancelled,
    /// "Save" on the form that edits the profile, with the texts as typed.
    ProfileSubmitted(ProfileEntry),
    /// "Try again" on the Account page, after the profile could not be read.
    ProfileRetryPressed,
    /// A language was chosen on the language page, and the place that keeps
    /// the choice answered: `kept` is whether the write worked.
    LanguageKept {
        /// The language that was chosen.
        language: Language,
        /// The choice was written.
        kept: bool,
    },
}

/// The answer of a port call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortAnswer {
    /// The answer of `start`.
    Started(Result<StartReport, StartFault>),
    /// The answer of `contacts` from the first page: the rows are replaced.
    ContactsLoaded(Result<ContactPage, ListFault>),
    /// The answer of `contacts` after a cursor: the rows come after the rows
    /// shown.
    MoreContactsLoaded(Result<ContactPage, ListFault>),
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
        answer: Result<Added, AddFault>,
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
    /// The answer of `page` for the contact `with`, asked with `older`.
    PageLoaded {
        /// The contact.
        with: AccountKey,
        /// The place the page was asked to end before; `None` for the newest.
        older: Option<HistoryPosition>,
        /// The page, or why not.
        answer: Result<HistorySlice, HistoryFault>,
    },
    /// The answer of `send` of `text` to the contact `to`.
    Sent {
        /// The contact.
        to: AccountKey,
        /// The text sent.
        text: MessageText,
        /// What started the send.
        origin: Origin,
        /// The ticket of the send: its pending row takes its answer.
        ticket: SendTicket,
        /// What the send came to, or why not.
        answer: Result<SendOutcome, SendFault>,
    },
    /// The answer of `delivery` for the send `send`: its state now, or
    /// `None` when the runtime does not follow it.
    DeliveryRead {
        /// The send.
        send: SendRef,
        /// Its state now.
        state: Option<Delivery>,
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
    /// The answer of `saved_node` of the operation `op`.
    NodeRead {
        /// The operation that asked.
        op: Op,
        /// The entry node, or why not.
        answer: Result<Option<SavedNode>, NodeRefusal>,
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
    /// The answer of `own_devices` of the operation `op`.
    DevicesLoaded {
        /// The operation that asked.
        op: Op,
        /// The devices of the account, or why not.
        answer: Result<Vec<DeviceRow>, DevicesFault>,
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
    /// The answer of `contact_profile` or `refresh_contact_profile` of the
    /// operation `op` for the contact `account`.
    ContactProfileLoaded {
        /// The operation that asked.
        op: Op,
        /// The contact.
        account: AccountKey,
        /// The profile the library holds, none, or why not.
        answer: Result<Option<ProfileView>, ProfileFault>,
    },
    /// The answer of `save_node` of the operation `op`.
    NodeSaved {
        /// The operation that asked.
        op: Op,
        /// Done, or why the node was not saved.
        answer: Result<(), NodeRefusal>,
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
    /// Read a page of the history: the port call `page`.
    LoadPage {
        /// The contact.
        with: AccountKey,
        /// The place the page ends before; `None` for the newest.
        older: Option<HistoryPosition>,
    },
    /// Send the text: the port call `send`.
    Send {
        /// The contact.
        to: AccountKey,
        /// The text.
        text: MessageText,
        /// What started the send.
        origin: Origin,
        /// The ticket of the send, handed back with its answer.
        ticket: SendTicket,
    },
    /// Read the delivery state of a send that is not final yet: the port
    /// call `delivery`. A delivery event of the runtime may come before the
    /// answer of its send; this read catches what it said.
    ReadDelivery(SendRef),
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
    /// Read the entry node of the settings file: the port call `saved_node`.
    ReadNode {
        /// The operation.
        op: Op,
    },
    /// Ask the saved entry node for its id: the port call `reach_node`. The
    /// answer comes back with `op`.
    ProbeNode {
        /// The operation.
        op: Op,
        /// The saved node, in the stored form that names its id.
        entry: NodeEntry,
    },
    /// Reach the node typed in the form: the port call `reach_node`. The
    /// answer comes back with `op`.
    ReachNode {
        /// The operation.
        op: Op,
        /// What the person typed.
        entry: NodeEntry,
    },
    /// Save the node that was reached: the port call `save_node`. The answer
    /// comes back with `op`.
    SaveNode {
        /// The operation.
        op: Op,
        /// The node the person was shown.
        node: ReachedNode,
    },
    /// Read the devices of the account: the port call `own_devices`. The
    /// answer comes back with `op`.
    LoadDevices {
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
    /// Read the profile of a contact: the port call `contact_profile`, or
    /// `refresh_contact_profile` when `fetch` is set. The answer comes back
    /// with `op`.
    LoadContactProfile {
        /// The operation.
        op: Op,
        /// The contact.
        account: AccountKey,
        /// Ask the nodes of the card of the contact first.
        fetch: bool,
    },
    /// Lock the app: the port call `lock`.
    Lock,
    /// The account is closed and the shell is the one of a new window: the
    /// window goes back to the unlock screen. The driver has nothing more to
    /// do.
    ReturnToUnlock {
        /// A message the person had not sent was dropped with the lock.
        draft_dropped: bool,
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
            me: None,
            contacts: Contacts::empty(),
            main: Main::Home,
            add: None,
            card: OwnCard::Idle,
            unnamed: Vec::new(),
            sends: Sends::new(),
            composers: BTreeMap::new(),
            pending: BTreeMap::new(),
            local: BTreeMap::new(),
            unplaced: BTreeMap::new(),
            next_ticket: 0,
            next_op: 0,
            erase: None,
            removal: None,
            alias: None,
            unalias: Unalias::Idle,
            deleted: None,
            settings: None,
            nodes: NodesPage::closed(),
            devices: DevicesPage::Closed,
            own_node: OwnNode::new(),
            active_devices: ActiveDevices::new(),
            profile: ProfilePage::closed(),
            account_number: None,
            locking: false,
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

    /// What the driver performs when the shell is first drawn.
    #[must_use]
    pub const fn first_effect() -> ShellEffect {
        ShellEffect::Start
    }

    /// Takes an event. The only way the state changes. On
    /// [`Outcome::Refused`] the state is as before.
    pub fn apply(&mut self, event: ShellEvent) -> Outcome {
        match self.step(event) {
            Ok((next, effect)) => {
                *self = next;
                Outcome::Moved(effect)
            }
            Err(refusal) => Outcome::Refused(refusal),
        }
    }

    /// The next state for `event`, or why the event is refused.
    fn step(&self, event: ShellEvent) -> Step {
        match event {
            ShellEvent::User(event) => self.on_user(event),
            ShellEvent::Port(answer) => self.on_answer(answer),
            ShellEvent::Runtime(event) => self.on_runtime(event),
        }
    }

    /// A press of the person.
    fn on_user(&self, event: UserEvent) -> Step {
        if self.locking {
            return Err(Refusal::Busy);
        }
        match event {
            UserEvent::RetryStartPressed => link::retry(self),
            UserEvent::HomePressed => Ok((
                Self {
                    main: Main::Home,
                    ..self.clone()
                },
                ShellEffect::None,
            )),
            UserEvent::ContactPressed(account) => details::open(self, account),
            UserEvent::MoreContactsPressed => contacts::more(self),
            UserEvent::ChatPressed(account) => conversation::open(self, account),
            UserEvent::DetailsPressed => conversation::details(self),
            UserEvent::SendMessagePressed => conversation::send_message(self),
            UserEvent::OlderPressed => conversation::older(self),
            UserEvent::SendSubmitted { to, text } => pending::submit(self, to, &text),
            UserEvent::RetryPressed(at) => delivery::retry(self, at),
            UserEvent::RetryPendingPressed(ticket) => pending::retry_pending(self, ticket),
            UserEvent::AddPressed => add::open(self),
            UserEvent::WayPressed(way) => add::way(self, way),
            UserEvent::SearchSubmitted(typed) => add::search(self, &typed),
            UserEvent::ResultPressed(account) => add::choose(self, account),
            UserEvent::BackPressed => add::back(self),
            UserEvent::AddConfirmed => add::confirm(self),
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
            UserEvent::EraseConfirmed => erase::confirm(self),
            UserEvent::DeletePressed => removal::ask(self),
            UserEvent::DeleteCancelled => removal::cancel(self),
            UserEvent::DeleteConfirmed => removal::confirm(self),
            UserEvent::AliasPressed => alias::ask(self),
            UserEvent::AliasCancelled => alias::cancel(self),
            UserEvent::RemoveAliasPressed => alias::unalias(self),
            UserEvent::AliasSubmitted(typed) => alias::submit(self, &typed),
            UserEvent::SettingsPressed => keep::open(self),
            UserEvent::SettingsClosed => keep::close(self),
            UserEvent::KeepSubmitted { choice, typed } => keep::submit(self, choice, &typed),
            UserEvent::KeepConfirmed => keep::confirm(self),
            UserEvent::KeepCancelled => keep::cancel(self),
            UserEvent::LockPressed => lock::press(self),
            UserEvent::SettingsPagePressed(page) => language::show(self, page),
            UserEvent::NodesPressed => own_node::to_nodes(self),
            UserEvent::NodeChangePressed => nodes::change(self),
            UserEvent::NodeLeft => nodes::leave(self),
            UserEvent::NodeSubmitted(entry) => nodes::submit(self, entry),
            UserEvent::NodeUsePressed => nodes::use_node(self),
            UserEvent::NodeNewPressed => nodes::ask_new(self),
            UserEvent::NodeKeepPressed => nodes::keep_saved(self),
            UserEvent::NodeNewConfirmed { ticked } => nodes::confirm_new(self, ticked),
            UserEvent::DevicesRetryPressed => devices::retry(self),
            UserEvent::ProfileEditPressed => profile::edit(self),
            UserEvent::ProfileCancelled => profile::cancel(self),
            UserEvent::ProfileSubmitted(entry) => profile::submit(self, &entry),
            UserEvent::ProfileRetryPressed => profile::retry(self),
            UserEvent::LanguageKept { language, kept } => language::kept(self, language, kept),
        }
    }

    /// The answer of a port call.
    fn on_answer(&self, answer: PortAnswer) -> Step {
        match answer {
            PortAnswer::Started(answer) => link::started(self, answer),
            PortAnswer::ContactsLoaded(answer) => Ok(contacts::loaded(self, answer)),
            PortAnswer::MoreContactsLoaded(answer) => Ok(contacts::more_loaded(self, answer)),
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
            PortAnswer::PageLoaded {
                with,
                older,
                answer,
            } => conversation::page_loaded(self, with, older, answer),
            PortAnswer::Sent {
                to,
                text,
                ticket,
                answer,
                ..
            } => delivery::sent(self, to, text, ticket, answer),
            PortAnswer::DeliveryRead { send, state } => {
                Ok(delivery::delivery_read(self, send, state))
            }
            PortAnswer::HistoryDeleted { op, with, answer } => {
                erase::deleted(self, op, with, answer)
            }
            PortAnswer::ContactDeleted { op, with, answer } => {
                removal::deleted(self, op, with, answer)
            }
            PortAnswer::AliasSet { op, with, answer } => alias::aliased(self, op, with, answer),
            PortAnswer::AliasCleared { op, with, answer } => alias::removed(self, op, with, answer),
            PortAnswer::SpaceLoaded { op, answer } => keep::space_loaded(self, op, answer),
            PortAnswer::KeepSet { op, keep, answer } => keep::saved(self, op, keep, answer),
            PortAnswer::NodeRead { op, answer } => nodes::read(self, op, answer),
            PortAnswer::NodeProbed { op, answer } => nodes::probed(self, op, answer),
            PortAnswer::NodeReached { op, answer } => nodes::reached(self, op, answer),
            PortAnswer::DevicesLoaded { op, answer } => devices::loaded(self, op, answer),
            PortAnswer::ProfileLoaded { op, answer } => profile::loaded(self, op, answer),
            PortAnswer::ProfilePublished { op, answer } => profile::published(self, op, answer),
            PortAnswer::ContactProfileLoaded {
                op,
                account,
                answer,
            } => details::profile_loaded(self, op, account, answer),
            PortAnswer::NodeSaved { op, answer } => nodes::saved(self, op, answer),
            PortAnswer::Locked => lock::locked(self),
        }
    }

    /// An event of the chat runtime.
    fn on_runtime(&self, event: ChatEvent) -> Step {
        match event {
            ChatEvent::Link(state) => link::changed(self, state),
            ChatEvent::Received { from } => Ok(conversation::received(self, from)),
            ChatEvent::ReceivedNotSaved { from, text } => {
                Ok(conversation::received_not_saved(self, from, text))
            }
            ChatEvent::Delivery { send, state } => Ok(delivery::delivery(self, send, state)),
            ChatEvent::OwnNode {
                node,
                name_and_port,
                answer,
            } => own_node::reported(self, node, name_and_port, answer),
            ChatEvent::Unnamed { text } => Ok((self.with_unnamed(text), ShellEffect::None)),
        }
    }

    /// This state with `text` kept as the newest unnamed message.
    fn with_unnamed(&self, text: MessageText) -> Self {
        let mut next = self.clone();
        next.unnamed.push(text);
        let extra = next.unnamed.len().saturating_sub(UNNAMED_KEPT);
        next.unnamed.drain(..extra);
        next
    }

    /// Whether `account` is a row of the side column.
    #[must_use]
    pub fn holds(&self, account: AccountKey) -> bool {
        self.contacts.rows.iter().any(|row| row.account == account)
    }

    /// The row of the side column of `account`.
    #[must_use]
    pub fn row(&self, account: AccountKey) -> Option<&crate::port::chat::ContactLine> {
        self.contacts.rows.iter().find(|row| row.account == account)
    }

    /// This state with the list read again. One read runs at a time: while
    /// one runs, the next is queued, and the answer of the one that runs is
    /// dropped, since it may have started before what changed the list.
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
