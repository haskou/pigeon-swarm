// SPDX-License-Identifier: AGPL-3.0-only
//! What the chat runtime holds between two commands.
//!
//! [`Shared`] lives on the runtime thread only, behind an `Rc<RefCell<..>>`.
//! A task borrows it for a few statements and never across an `await`: it
//! copies out what a call needs (a clone of the handle, the receiver id) and
//! writes back what came of it.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::handle::{ConversationListCursor, MessagePlace};
use pigeon_sdk::linking_code::CheckCode;
use pigeon_sdk::profile::username::AccountHandle;
use pigeon_sdk::{
    AccountId, ContactCard, ContactListCursor, DeviceAuthPublicKey, Handle, MessageRequestName,
};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{Mutex, Notify};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;

use super::super::settings::LibrarySettings;
use super::account::Account;
use super::account_at::Asked;
use super::alike::Names;
use super::calls::Confirm;
use super::commands::Commands;
use super::contact_devices::Listed;
use super::delivery::Follow;
use super::mapping::no_inbox_fault;
use super::requests::RequestNames;
use super::reserved::{Own, Reserved};
use super::retry::Due;
use super::timing::{CONFIRM_WAIT_START, RECEIVE_WINDOW, next_confirm_wait};
use crate::port::account_at::OwnNodeSays;
use crate::port::chat::{
    AccountKey, ChatEvent, ContactName, ContactsCursor, DeviceLineId, HistoryPosition, LinkState,
    RowKey, SendFault, StartFault, Trust,
};
use crate::port::devices::{OwnDeviceId, RemovalWait};
use crate::port::first_run::AccountNumber;
use crate::port::pasted_seed::PastedSeed;

/// The state of the runtime, shared by its tasks on its one thread.
///
/// `H` is the account the runtime serves: the library handle, except in the
/// tests of the lifecycle.
pub(super) type SharedState<H = Handle> = Rc<RefCell<Shared<H>>>;

/// The state of the runtime.
pub(super) struct Shared<H: Account = Handle> {
    /// The open account, once the first run handed it over.
    pub(super) session: Option<ChatSession<H>>,
    /// Where the events for the UI go.
    pub(super) events: UnboundedSender<ChatEvent>,
    /// The values of the settings file the runtime hands to the library: the
    /// page size of the history and the bounds of the re-check.
    pub(super) library: LibrarySettings,
    /// Every task the runtime started that may still run: the commands, the
    /// inbox loop and the tick. The quit stops them all before the account is
    /// closed.
    pub(super) tasks: Vec<JoinHandle<()>>,
    /// The commands of the person that run now.
    pub(super) commands: Commands,
    /// The pasteboard for the text of a paper copy that matched; `None` where
    /// the app leaves a pasted copy alone.
    pub(super) pasted_seed: Option<Box<dyn PastedSeed>>,
    /// The one clock of the reads of the inbox: no read that the runtime makes by
    /// itself starts before. Never more than a window ahead.
    next_read: Option<Instant>,
    /// The number of the delivery state given out last. It counts for the
    /// whole run, over every account that is opened, so a later state always
    /// has a higher number.
    pub(super) told_count: u64,
    /// The number of the change of a contact's devices given out last. It counts
    /// for the whole run too, so a number of one account ends nothing of another.
    device_line_count: u64,
    /// The number of the own device given out last. It counts for the whole run
    /// too, so a number of one account names no device of another.
    own_device_count: u64,
}

impl<H: Account> Shared<H> {
    /// The state of a runtime that holds no account yet.
    pub(super) fn new(
        events: UnboundedSender<ChatEvent>,
        library: LibrarySettings,
    ) -> SharedState<H> {
        Rc::new(RefCell::new(Self {
            session: None,
            events,
            library,
            tasks: Vec::new(),
            commands: Commands::default(),
            pasted_seed: None,
            next_read: None,
            told_count: 0,
            device_line_count: 0,
            own_device_count: 0,
        }))
    }

    /// Keeps `task` for the quit, and forgets the tasks that ended.
    pub(super) fn track(&mut self, task: JoinHandle<()>) {
        self.tasks.retain(|running| !running.is_finished());
        self.tasks.push(task);
    }

    /// When the inbox is read next, while that time is still to come.
    pub(super) fn next_read(&self) -> Option<Instant> {
        self.next_read.filter(|next| *next > Instant::now())
    }

    /// The inbox is not read before `at`, nor before a later time that was set.
    pub(super) fn no_read_before(&mut self, at: Instant) {
        self.next_read = self.next_read.max(Some(at));
    }

    /// A command of the person ended the read of the inbox that began at `began`.
    /// The next one starts where the window that runs now ends, counted from
    /// `began`: the own node sees its time, which tells the window of the command
    /// and never its moment.
    pub(super) fn read_was_cut(&mut self, began: Instant) {
        let windows = began
            .elapsed()
            .as_nanos()
            .div_ceil(RECEIVE_WINDOW.as_nanos())
            .max(1);
        let windows = u32::try_from(windows).unwrap_or(u32::MAX);
        self.no_read_before(began + RECEIVE_WINDOW.saturating_mul(windows));
    }

    /// The number of one more change of a contact's devices.
    pub(super) const fn next_device_line(&mut self) -> DeviceLineId {
        self.device_line_count = self.device_line_count.saturating_add(1);
        DeviceLineId::new(self.device_line_count)
    }

    /// The number of the own device with the key `key`: the one it has in this
    /// session, or one more. `None` with no session.
    pub(super) fn own_device(&mut self, key: &DeviceAuthPublicKey) -> Option<OwnDeviceId> {
        let session = self.session.as_mut()?;
        if let Some((held, _)) = session.own_devices.iter().find(|(_, of)| of == key) {
            return Some(*held);
        }
        self.own_device_count = self.own_device_count.saturating_add(1);
        let next = OwnDeviceId::new(self.own_device_count);
        session.own_devices.push((next, *key));
        Some(next)
    }

    /// Keeps what the last open of the account came to: its fault, or none while
    /// one runs that the person asked for, and after one that worked.
    pub(super) fn open_came_to(&mut self, fault: Option<StartFault>) {
        if let Some(session) = self.session.as_mut() {
            session.open_fault = fault;
        }
    }

    /// Whether the ticks have nothing left to serve: no account is held, or
    /// the account is gone (device removed or closed).
    pub(super) fn ticks_over(&self) -> bool {
        self.session
            .as_ref()
            .is_none_or(|session| session.loop_ended)
    }

    /// Sends `event` to the UI. A UI that is gone needs no event.
    pub(super) fn emit(&self, event: ChatEvent) {
        let _ = self.events.send(event);
    }
}

/// Whether the open is tried again by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Trying {
    /// A task of `reopen` runs.
    Yes,
    /// A task of `reopen` runs still and asks no more: a start of the person
    /// ended in a fault that only the person tries again.
    Ended,
    /// None does.
    No,
}

/// The open account and what the runtime learned about it.
pub(super) struct ChatSession<H: Account = Handle> {
    /// The open account.
    pub(super) handle: H,
    /// The node the account was published on; `None` for the account of a
    /// removed device, which is read only. Every call that asks a node takes
    /// the node from here, so without one none of them runs.
    pub(super) node: Option<String>,
    /// The own account.
    pub(super) own: AccountId,
    /// The reserved names the session runs with: every name another account
    /// chose is made with them.
    pub(super) reserved: Reserved,
    /// The inbox, once it is open.
    pub(super) rid: Option<H::Inbox>,
    /// Why the last open gave no inbox ([`Shared::open_came_to`]).
    pub(super) open_fault: Option<StartFault>,
    /// The link the UI was told last; `None` until the inbox is read.
    pub(super) link: Option<LinkState>,
    /// Comes when the node begins to hand over only a part of the messages.
    pub(super) partly_began: Rc<Notify>,
    /// What the node said last about the account, when it was asked after an
    /// open. In memory only.
    pub(super) node_says: Option<OwnNodeSays>,
    /// After which open the node was asked that last.
    pub(super) asked_node: Asked,
    /// The task that asks the node that.
    pub(super) asking: Option<AbortHandle>,
    /// The re-check of the own device list runs.
    pub(super) recheck_started: bool,
    /// Held while the inbox opens: one open at a time.
    pub(super) opening: Rc<Mutex<()>>,
    /// The open is tried again by itself, for a node that was away.
    pub(super) trying: Trying,
    /// The inbox loop and the ticks were started.
    pub(super) loop_running: bool,
    /// The inbox loop ended because the account is gone (the device was
    /// removed, the account closed): the ticks stop too.
    pub(super) loop_ended: bool,
    /// The account of every contact the UI was shown or added, by its key:
    /// the UI hands back a key, never an account. In memory only.
    pub(super) accounts: Held<AccountId>,
    /// The account of every message request of the list read last, by its
    /// key. A key here opens no chat and sends nothing: it moves to
    /// `accounts` when the request is accepted.
    pub(super) requests: HashMap<AccountKey, AccountId>,
    /// What the library calls each request the page can ask to delete with
    /// others. In memory only.
    pub(super) request_names: RequestNames<MessageRequestName>,
    /// The start of the next page of the contact list.
    pub(super) list_cursors: ListCursors<ContactListCursor>,
    /// The start of the next page of the chats.
    pub(super) chat_cursors: ListCursors<ConversationListCursor>,
    /// The username each contact was added by, as the library gave it (`None`
    /// for a contact with none), so a read of the chats does not ask for each
    /// one again. In memory only.
    pub(super) usernames: HashMap<AccountKey, Option<ContactName>>,
    /// The names that are compared with one another. In memory only.
    pub(super) names: Names,
    /// Held by each read of the inbox. A step that must not be overtaken by a
    /// read (an add and the confirm that follows it, a send and the page read
    /// after it) holds it too.
    pub(super) loop_gate: Rc<Mutex<()>>,
    /// The accounts the last search found: the UI hands back a key of one.
    pub(super) last_search: Vec<AccountHandle>,
    /// The card the person pasted last, read and not added yet.
    pub(super) last_card: Option<ContactCard>,
    /// The account of the last add, when the library refused it because its keys
    /// changed and holds the account: only its number is asked for. It is in no
    /// list of this session, for the person is neither a contact nor the sender of
    /// a request.
    pub(super) refused_add: Option<AccountId>,
    /// The contacts whose profile was asked for since the account was opened, or
    /// since they were added or accepted.
    pub(super) fetched: HashSet<AccountKey>,
    /// Where the library says each message of the pages given out is, by its
    /// lasting key. In memory only.
    pub(super) places: BTreeMap<RowKey, MessagePlace>,
    /// Held by each send: one send at a time, so the messages are stored in
    /// the order they were sent.
    pub(super) send_lock: Rc<Mutex<()>>,
    /// The contacts with something to send: the tick tries them again.
    pub(super) due: Due,
    /// The own messages whose delivery state can still change: the tick reads
    /// them.
    pub(super) follow: Follow,
    /// The trust in each contact as it was read last. In memory only.
    pub(super) trusts: HashMap<AccountKey, Trust>,
    /// The send that the library runs now, once it is known where its message
    /// goes.
    pub(super) sending: Option<Sending>,
    /// Held by each change and each renewal of the own username: one at a
    /// time.
    pub(super) username_turns: Rc<Mutex<()>>,
    /// What the last renewal of the own username in this run came to.
    pub(super) last_renewal: LastRenewal,
    /// Why the removal of a device is not finished, as the UI was told last.
    pub(super) removal_told: Vec<RemovalWait>,
    /// The key of each own device the UI was shown, by its number: the UI hands
    /// back a number, never a key. In memory only.
    pub(super) own_devices: Vec<(OwnDeviceId, DeviceAuthPublicKey)>,
    /// The changes of a contact's devices as they were listed last. Held by each
    /// list and each ending of one.
    pub(super) device_changes: Listed,
}

/// The send that the library runs now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Sending {
    /// The contact.
    pub(super) with: AccountKey,
    /// The place of the newest message of the chat before the send, `None` for a
    /// chat with no message: the message of the send is stored after it.
    pub(super) after: Option<HistoryPosition>,
}

/// What the last renewal of the own username came to, as far as the page of the
/// username shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LastRenewal {
    /// No renewal of this run lost a key, or a later one was taken.
    KeysKept,
    /// The node does not keep the username under a key any more.
    KeyLost,
}

impl<H: Account> ChatSession<H> {
    /// The session of the account `own`, open as `handle` and published on
    /// `node`; without a node it is read only.
    pub(super) fn new(handle: H, node: impl Into<Option<String>>, own: Own) -> Self {
        Self {
            handle,
            node: node.into(),
            own: own.id,
            reserved: own.reserved,
            rid: None,
            open_fault: None,
            link: None,
            partly_began: Rc::default(),
            node_says: None,
            asked_node: Asked::Never,
            asking: None,
            recheck_started: false,
            opening: Rc::new(Mutex::new(())),
            trying: Trying::No,
            loop_running: false,
            loop_ended: false,
            accounts: Held::default(),
            requests: HashMap::new(),
            request_names: RequestNames::default(),
            list_cursors: ListCursors::default(),
            chat_cursors: ListCursors::default(),
            usernames: HashMap::new(),
            names: Names::default(),
            loop_gate: Rc::new(Mutex::new(())),
            last_search: Vec::new(),
            last_card: None,
            refused_add: None,
            fetched: HashSet::new(),
            places: BTreeMap::new(),
            send_lock: Rc::new(Mutex::new(())),
            due: Due::default(),
            follow: Follow::default(),
            trusts: HashMap::new(),
            sending: None,
            username_turns: Rc::new(Mutex::new(())),
            last_renewal: LastRenewal::KeysKept,
            removal_told: Vec::new(),
            own_devices: Vec::new(),
            device_changes: Listed::default(),
        }
    }

    /// The link is `state` now, as the UI is told.
    pub(super) fn link_is(&mut self, state: LinkState) {
        self.link = Some(state);
        if state == LinkState::Partly {
            self.partly_began.notify_one();
        }
    }

    /// The person added the contact `key`: what was asked of its nodes before
    /// counts no more.
    pub(super) fn added(&mut self, key: AccountKey, account: AccountId) {
        self.accounts.hold(key, account);
        self.accounts.wait_no_more(&key);
        // An add can store another username: the stored one is read again.
        self.usernames.remove(&key);
        self.fetched.remove(&key);
    }

    /// The person accepted the request of `key`: it is a contact now.
    pub(super) fn accepted(&mut self, key: AccountKey, account: AccountId) {
        self.requests.remove(&key);
        self.accounts.hold(key, account);
        self.fetched.remove(&key);
    }

    /// The inbox that an accept and a send go out of, or why no inbox opened. An
    /// accept and a message sent again ask here before any call of the library, so
    /// they say the same. A new text needs none: with no inbox it is kept.
    ///
    /// Most often the node is away. An open that was refused or that failed is
    /// named as what it was, and so is the account of a removed device, which
    /// has no node.
    pub(super) fn inbox(&self) -> Result<H::Inbox, SendFault> {
        match (self.rid, &self.node) {
            (Some(rid), _) => Ok(rid),
            (None, None) => Err(SendFault::DeviceRemoved),
            (None, Some(_)) => Err(no_inbox_fault(self.open_fault)),
        }
    }
}

/// The start of the next page of a list as the library gave it, with
/// the cursor the UI was given for it. Only the page read last has one: a read
/// after it makes the cursor of the read before it stale.
pub(super) struct ListCursors<C> {
    /// The cursor of the UI and the cursor of the library behind it.
    newest: Option<(ContactsCursor, C)>,
    /// The number of the next cursor the UI is given.
    issued: u64,
}

impl<C> Default for ListCursors<C> {
    fn default() -> Self {
        Self {
            newest: None,
            issued: 0,
        }
    }
}

impl<C: Copy> ListCursors<C> {
    /// Keeps `next`, the start of the next page, and gives the cursor the UI
    /// hands back for it; `None` when the list ended.
    pub(super) fn keep(&mut self, next: Option<C>) -> Option<ContactsCursor> {
        self.newest = next.map(|library| {
            let ticket = ContactsCursor::new(self.issued);
            self.issued = self.issued.saturating_add(1);
            (ticket, library)
        });
        self.newest.map(|(ticket, _)| ticket)
    }

    /// The cursor of the library behind `ticket`, when it is the newest.
    pub(super) fn get(&self, ticket: ContactsCursor) -> Option<C> {
        self.newest
            .filter(|(newest, _)| *newest == ticket)
            .map(|(_, library)| library)
    }
}

/// The contacts of a session: added or listed since the account was handed
/// over, in the order they came, each once, with the value kept for each (the
/// account), and the ones whose senders could not be confirmed yet. In memory
/// only: nothing of it is stored.
pub(super) struct Held<A> {
    /// The keys, in the order they came.
    order: Vec<AccountKey>,
    /// The value of each key.
    values: HashMap<AccountKey, A>,
    /// The keys whose confirm failed, each with its wait: the tick tries again.
    unconfirmed: HashMap<AccountKey, ConfirmWait>,
}

/// How long a contact whose confirm failed waits for the next try.
struct ConfirmWait {
    /// The wait since the last failure.
    wait: Duration,
    /// Its end.
    until: Instant,
}

impl<A> Default for Held<A> {
    fn default() -> Self {
        Self {
            order: Vec::new(),
            values: HashMap::new(),
            unconfirmed: HashMap::new(),
        }
    }
}

impl<A: Copy> Held<A> {
    /// Holds `value` under `key`, last in the order; `false` for a key held
    /// already, which keeps its place and its value.
    pub(super) fn hold(&mut self, key: AccountKey, value: A) -> bool {
        if self.values.contains_key(&key) {
            return false;
        }
        self.values.insert(key, value);
        self.order.push(key);
        true
    }

    /// The value held under `key`.
    pub(super) fn get(&self, key: &AccountKey) -> Option<&A> {
        self.values.get(key)
    }

    /// Lets go of `key`.
    pub(super) fn remove(&mut self, key: &AccountKey) {
        self.unconfirmed.remove(key);
        if self.values.remove(key).is_some() {
            self.order.retain(|held| held != key);
        }
    }

    /// Records what the confirm of `key` came to: a failed one waits, longer
    /// after each failure, a contact with no target waits for nothing, and
    /// another account is let go of.
    pub(super) fn record(&mut self, key: AccountKey, outcome: Confirm) {
        match outcome {
            Confirm::Done | Confirm::NoTarget => self.wait_no_more(&key),
            Confirm::Failed => {
                if self.values.contains_key(&key) {
                    let last = self.unconfirmed.get(&key).map(|last| last.wait);
                    let wait = last.map_or(CONFIRM_WAIT_START, next_confirm_wait);
                    let until = Instant::now() + wait;
                    self.unconfirmed.insert(key, ConfirmWait { wait, until });
                }
            }
            Confirm::OtherAccount => self.remove(&key),
        }
    }

    /// Ends the wait of `key` for a new confirm: none is tried.
    fn wait_no_more(&mut self, key: &AccountKey) {
        self.unconfirmed.remove(key);
    }

    /// The key whose confirm is tried next: of the ones whose wait is over at
    /// `now`, in the order they came, the first after `last`, or the first.
    pub(super) fn next_to_confirm(
        &self,
        last: Option<AccountKey>,
        now: Instant,
    ) -> Option<AccountKey> {
        let is_over = |key: &&AccountKey| {
            let waits = self.unconfirmed.get(key);
            waits.is_some_and(|waits| waits.until <= now)
        };
        let after = last
            .and_then(|last| self.order.iter().position(|key| *key == last))
            .map_or(0, |place| place + 1);
        self.order
            .iter()
            .skip(after)
            .find(is_over)
            .or_else(|| self.order.iter().find(is_over))
            .copied()
    }

    /// Every key with its value, in the order they came.
    #[cfg(test)]
    pub(super) fn listed(&self) -> Vec<(AccountKey, A)> {
        self.order
            .iter()
            .filter_map(|key| self.values.get(key).map(|value| (*key, *value)))
            .collect()
    }
}

/// The key of the account `account`.
pub(in crate::backend) fn key_of(account: &AccountId) -> AccountKey {
    AccountKey::new(*account.as_bytes())
}

/// The account number of `account`, as the account library writes it.
pub(super) fn number_of(account: &AccountId) -> AccountNumber {
    AccountNumber::new(CheckCode::of(account).to_display_text())
}

#[cfg(test)]
mod tests;
