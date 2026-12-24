// SPDX-License-Identifier: AGPL-3.0-only
//! A double of the open account: it records every call of the lifecycle and of
//! the retries in order, with the time it began, and answers from a script.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{
    AccountId, HandleError, HistoryRowId, IdentityPqPublicKey, IdentityPublicKey, InboxOutcome,
    NetworkId, NetworkNodes, NodeRoles, OutgoingText, RecheckSettings,
};
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::Account;
use crate::backend::account_at::{ANSWER_LIMIT, NodeSays};
use crate::backend::chat::calls::Contact;
use crate::backend::chat::own_node::NotItself;
use crate::backend::chat::reserved::{Own, Reserved};
use crate::backend::chat::retry::{Outbox, Page, Resent};
use crate::backend::chat::session::{LastRenewal, key_of};
use crate::backend::chat::space::History;
use crate::backend::chat::username::Renewal;
use crate::port::chat::{AccountKey, ListFault, Trust};
use crate::port::devices::RemovalWait;
use crate::port::first_run::{NodeRefusal, SavedNode};
use crate::port::space::{Fullness, KeepNewest};
use crate::port::username::{OwnName, UsernameWrite};

/// The inbox the double opens.
pub(in crate::backend::chat) const INBOX: u8 = 7;

/// The row of every text the double stores.
pub(in crate::backend::chat) const STORED: HistoryRowId = HistoryRowId::from_bytes([3; 16]);

/// One call of the lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::backend::chat) enum Call {
    /// The re-check started, with these settings.
    StartRecheck(RecheckSettings),
    /// A rotation round began.
    Rotations,
    /// The renewal of the username was asked for.
    RenewUsername,
    /// An inbox opened.
    PublishInbox,
    /// A read of `inbox` began.
    Receive {
        /// The inbox read.
        inbox: u8,
        /// The window asked for.
        window: Duration,
        /// The interval asked for.
        interval: Duration,
    },
    /// The delivery of `inbox` was confirmed.
    ConfirmDelivered(u8),
    /// A text to this contact was given to be written to the profile, in the place
    /// of that one.
    StoreUnsent(AccountKey, Option<HistoryRowId>),
    /// A page of the contacts with something to send was read.
    ToSend,
    /// The inbox was read once.
    Poll,
    /// What waits for this contact was sent again.
    Resend(AccountKey),
    /// The close began.
    Close,
    /// The close is done: its future was awaited to the end.
    Closed,
}

/// What a call for the username leaves behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Leaves {
    /// What was held.
    Same,
    /// This username.
    Holds(OwnName),
    /// A store that cannot be read.
    Unreadable,
}

/// What the double was told to do, and what it saw.
#[derive(Default)]
struct State {
    /// Every call, with the time it began.
    calls: RefCell<Vec<(Call, Instant)>>,
    /// The answers of the next reads; a read after the last one never ends.
    reads: RefCell<VecDeque<Result<InboxOutcome, HandleError>>>,
    /// How long a rotation round takes.
    rotation_work: Cell<Duration>,
    /// Why the removal of a device is not finished.
    removal_waits: RefCell<Vec<RemovalWait>>,
    /// The next read of why the removal of a device waits fails, once.
    removal_silent: Cell<bool>,
    /// The answers of the next calls for the username, and what each leaves; a
    /// call after the last one has nothing to send.
    renewals: RefCell<VecDeque<(Renewal, Leaves)>>,
    /// The error of the next change of the username, once, or none, and what the
    /// change leaves.
    change: RefCell<Option<(Option<HandleError>, Leaves)>>,
    /// The username that is held, or none.
    held: RefCell<Option<OwnName>>,
    /// The username cannot be read.
    unreadable: Cell<bool>,
    /// What the own node is while it does not answer; none while it does.
    away: Cell<Option<NotItself>>,
    /// When the own node was asked whether it answers.
    asked_node: RefCell<Vec<Instant>>,
    /// How long the opening of an inbox takes.
    opening: Cell<Duration>,
    /// The error of the next opening of an inbox, once.
    next_publish: RefCell<Option<HandleError>>,
    /// The contacts with something to send, one on each page.
    to_send: RefCell<Vec<AccountId>>,
    /// How many reads of a later page find that the list changed.
    list_changes: Cell<usize>,
    /// The answers of the next polls; a poll after the last one finds nothing.
    polls: RefCell<VecDeque<Result<Option<InboxOutcome>, HandleError>>>,
    /// The mailbox cannot be read.
    mailbox_silent: Cell<bool>,
    /// The queue for first messages cannot be read.
    first_messages_silent: Cell<bool>,
    /// The library is too busy to say which read failed.
    busy_with_questions: Cell<bool>,
    /// The time a poll takes when there is always another message; none when
    /// the polls follow their script.
    flooded: Cell<Option<Duration>>,
    /// What the next resends to a contact come to; the ones after the last
    /// leave nothing.
    resends: RefCell<BTreeMap<AccountKey, VecDeque<Resent>>>,
    /// The thread of the library, which runs one call at a time: held by each
    /// read of the inbox and each call of a command.
    owner: Mutex<()>,
    /// A read after the last scripted one ends with nothing after its window.
    quiet: Cell<bool>,
    /// No text that is given to be stored has an answer.
    store_silent: Cell<bool>,
    /// The error of the next text that is given to be stored, once.
    next_store: RefCell<Option<HandleError>>,
    /// Runs in the middle of the next resend.
    during_resend: RefCell<Option<Box<dyn FnOnce()>>>,
    /// The trust in every contact; none is one that was never compared.
    trust: Cell<Option<Trust>>,
    /// The account of the next read of how full the history is, and its answer.
    history: RefCell<Option<(AccountId, Result<Fullness, HandleError>)>>,
    /// The node the account keeps, or that its record cannot be read.
    kept: RefCell<Option<Result<SavedNode, NodeRefusal>>>,
    /// How long the read of that record waits.
    kept_after: Cell<Duration>,
    /// What each node says about the account, by its address, after how long. A
    /// node with no answer here is silent for the longest wait.
    words: RefCell<BTreeMap<String, (NodeSays, Duration)>>,
    /// Which nodes were asked about the account, and when.
    asked_account: RefCell<Vec<(String, Instant)>>,
}

/// The recording double. Clones share what it saw.
#[derive(Clone, Default)]
pub(in crate::backend::chat) struct Recording(Rc<State>);

impl Recording {
    /// A double whose reads end with `reads`, one answer each, in order.
    pub(in crate::backend::chat) fn answering(
        reads: Vec<Result<InboxOutcome, HandleError>>,
    ) -> Self {
        let double = Self::default();
        *double.0.reads.borrow_mut() = reads.into();
        double
    }

    /// From now on a read with no scripted answer finds nothing: it ends when
    /// its window does.
    pub(in crate::backend::chat) fn stay_quiet(&self) {
        self.0.quiet.set(true);
    }

    /// One call of the library that answers at once when its turn comes: it
    /// waits for the call that runs.
    pub(in crate::backend::chat) async fn ask(&self) {
        let _turn = self.0.owner.lock().await;
    }

    /// From now on the removal of a device waits for `waits`.
    pub(in crate::backend::chat) fn removal_waits_for(&self, waits: Vec<RemovalWait>) {
        *self.0.removal_waits.borrow_mut() = waits;
    }

    /// The next read of why the removal of a device waits fails.
    pub(in crate::backend::chat) fn removal_cannot_be_read_once(&self) {
        self.0.removal_silent.set(true);
    }

    /// Every rotation round takes `work` from now on.
    pub(in crate::backend::chat) fn rotations_take(&self, work: Duration) {
        self.0.rotation_work.set(work);
    }

    /// The next renewals of the username end with `renewals`, in order.
    pub(super) fn renewals_end(&self, renewals: Vec<Renewal>) {
        *self.0.renewals.borrow_mut() = renewals
            .into_iter()
            .map(|answer| (answer, Leaves::Same))
            .collect();
    }

    /// The username `held` is held, and the next calls for it end with
    /// `renewals`, in order.
    pub(super) fn username_goes(&self, held: OwnName, renewals: Vec<(Renewal, Leaves)>) {
        *self.0.held.borrow_mut() = Some(held);
        *self.0.renewals.borrow_mut() = renewals.into();
    }

    /// The answer of the next call for the username, after what it leaves.
    fn next_renewal(&self) -> Renewal {
        let next = self.0.renewals.borrow_mut().pop_front();
        let Some((answer, leaves)) = next else {
            return Renewal::NotDue;
        };
        self.leave(leaves);
        answer
    }

    /// The username is left as `leaves` says.
    fn leave(&self, leaves: Leaves) {
        match leaves {
            Leaves::Same => {}
            Leaves::Holds(held) => *self.0.held.borrow_mut() = Some(held),
            Leaves::Unreadable => self.0.unreadable.set(true),
        }
    }

    /// The username `held` is held, and the next change of it fails with
    /// `error`, or works, and leaves `leaves`.
    pub(super) fn change_goes(&self, held: OwnName, error: Option<HandleError>, leaves: Leaves) {
        *self.0.held.borrow_mut() = Some(held);
        *self.0.change.borrow_mut() = Some((error, leaves));
    }

    /// From now on the own node does not answer for `why`; it answers for none.
    pub(in crate::backend::chat) fn node_is_away(&self, why: Option<NotItself>) {
        self.0.away.set(why);
    }

    /// When the own node was asked whether it answers, in order.
    pub(in crate::backend::chat) fn asked_node(&self) -> Vec<Instant> {
        self.0.asked_node.borrow().clone()
    }

    /// From now on the opening of an inbox takes `work`.
    pub(in crate::backend::chat) fn opening_takes(&self, work: Duration) {
        self.0.opening.set(work);
    }

    /// The next opening of an inbox fails with `error`, and only that one.
    pub(in crate::backend::chat) fn fail_next_publish(&self, error: HandleError) {
        *self.0.next_publish.borrow_mut() = Some(error);
    }

    /// From now on a text that is given to be stored has no answer.
    pub(in crate::backend::chat) fn never_answer_a_store(&self) {
        self.0.store_silent.set(true);
    }

    /// The next text that is given to be stored fails with `error`.
    pub(in crate::backend::chat) fn fail_next_store(&self, error: HandleError) {
        *self.0.next_store.borrow_mut() = Some(error);
    }

    /// The library lists `accounts` as the contacts with something to send.
    pub(in crate::backend::chat) fn has_to_send(&self, accounts: &[AccountId]) {
        *self.0.to_send.borrow_mut() = accounts.to_vec();
    }

    /// The next `times` reads of a later page find that the list changed.
    pub(in crate::backend::chat) fn change_the_list(&self, times: usize) {
        self.0.list_changes.set(times);
    }

    /// The next polls of the inbox end with `polls`.
    pub(in crate::backend::chat) fn poll_gives(
        &self,
        polls: Vec<Result<Option<InboxOutcome>, HandleError>>,
    ) {
        *self.0.polls.borrow_mut() = polls.into();
    }

    /// The mailbox cannot be read from now on when `silent`.
    pub(in crate::backend::chat) fn silence_the_mailbox(&self, silent: bool) {
        self.0.mailbox_silent.set(silent);
    }

    /// The queue for first messages cannot be read from now on when `silent`.
    pub(in crate::backend::chat) fn silence_the_first_messages(&self, silent: bool) {
        self.0.first_messages_silent.set(silent);
    }

    /// From now on the library is too busy to say which read failed.
    pub(in crate::backend::chat) fn answer_no_question(&self) {
        self.0.busy_with_questions.set(true);
    }

    /// Whether a read failed, unless the library is too busy to say it.
    fn say_failed(&self, failed: &Cell<bool>) -> Result<bool, HandleError> {
        if self.0.busy_with_questions.get() {
            Err(HandleError::Busy)
        } else {
            Ok(failed.get())
        }
    }

    /// From now on every poll finds a new message, after `each`.
    pub(in crate::backend::chat) fn flood(&self, each: Duration) {
        self.0.flooded.set(Some(each));
    }

    /// The next resends to `account` come to `resents`.
    pub(in crate::backend::chat) fn resend_gives(&self, account: AccountId, resents: &[Resent]) {
        let resents = resents.iter().copied().collect();
        self.0
            .resends
            .borrow_mut()
            .insert(key_of(&account), resents);
    }

    /// From now on the trust in every contact is `trust`.
    pub(in crate::backend::chat) fn trust_is(&self, trust: Trust) {
        self.0.trust.set(Some(trust));
    }

    /// The next read of how full the history is, asked for `own`, ends with
    /// `answer`.
    pub(in crate::backend::chat) fn history_takes(
        &self,
        own: AccountId,
        answer: Result<Fullness, HandleError>,
    ) {
        *self.0.history.borrow_mut() = Some((own, answer));
    }

    /// From now on the account keeps `node`.
    pub(in crate::backend::chat) fn keeps(&self, node: SavedNode) {
        *self.0.kept.borrow_mut() = Some(Ok(node));
    }

    /// From now on the record of the kept node cannot be read.
    pub(in crate::backend::chat) fn keeps_an_unreadable_node(&self) {
        *self.0.kept.borrow_mut() = Some(Err(NodeRefusal::Malformed));
    }

    /// From now on the read of the kept node takes `wait`.
    pub(in crate::backend::chat) fn kept_node_after(&self, wait: Duration) {
        self.0.kept_after.set(wait);
    }

    /// From now on the node at `address` answers `says` after `wait` when it is
    /// asked about the account.
    pub(in crate::backend::chat) fn node_says(
        &self,
        address: &str,
        says: NodeSays,
        wait: Duration,
    ) {
        let answer = (says, wait);
        self.0.words.borrow_mut().insert(address.to_owned(), answer);
    }

    /// Which nodes were asked about the account, in order, and when.
    pub(in crate::backend::chat) fn asked_account(&self) -> Vec<(String, Instant)> {
        self.0.asked_account.borrow().clone()
    }

    /// `step` runs in the middle of the next resend.
    pub(in crate::backend::chat) fn during_the_next_resend(&self, step: impl FnOnce() + 'static) {
        *self.0.during_resend.borrow_mut() = Some(Box::new(step));
    }

    /// Whom the resends so far went to, in order.
    pub(in crate::backend::chat) fn resent(&self) -> Vec<AccountKey> {
        self.calls()
            .into_iter()
            .filter_map(|call| match call {
                Call::Resend(key) => Some(key),
                _ => None,
            })
            .collect()
    }

    /// Every call so far, in order.
    pub(in crate::backend::chat) fn calls(&self) -> Vec<Call> {
        self.0
            .calls
            .borrow()
            .iter()
            .map(|(call, _)| call.clone())
            .collect()
    }

    /// The time each call of the kind `kind` began, in order.
    pub(in crate::backend::chat) fn times_of(&self, kind: &Call) -> Vec<Instant> {
        self.0
            .calls
            .borrow()
            .iter()
            .filter(|(call, _)| call == kind)
            .map(|(_, at)| *at)
            .collect()
    }

    /// How many calls of the kind `kind` were made.
    pub(in crate::backend::chat) fn count(&self, kind: &Call) -> usize {
        self.times_of(kind).len()
    }

    fn record(&self, call: Call) {
        self.0.calls.borrow_mut().push((call, Instant::now()));
    }
}

impl Account for Recording {
    type Inbox = u8;

    fn start_own_list_recheck(
        &self,
        _networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
    ) -> impl Future<Output = Result<(), HandleError>> {
        self.record(Call::StartRecheck(settings));
        async { Ok(()) }
    }

    async fn run_due_rotations(
        &self,
        _network: &NetworkId,
        _roles: &NodeRoles,
    ) -> Result<(), HandleError> {
        self.record(Call::Rotations);
        tokio::time::sleep(self.0.rotation_work.get()).await;
        Ok(())
    }

    fn removal_waits(&self) -> impl Future<Output = Result<Vec<RemovalWait>, HandleError>> {
        std::future::ready(if self.0.removal_silent.take() {
            Err(HandleError::Busy)
        } else {
            Ok(self.0.removal_waits.borrow().clone())
        })
    }

    fn renew_username(
        &self,
        _network: &NetworkId,
        _roles: &NodeRoles,
    ) -> impl Future<Output = Renewal> {
        self.record(Call::RenewUsername);
        let answer = self.next_renewal();
        async move {
            // Other work runs first, as during a call to the thread of the library.
            tokio::task::yield_now().await;
            answer
        }
    }

    fn change_username(
        &self,
        _network: &NetworkId,
        _roles: &NodeRoles,
        _write: &UsernameWrite,
    ) -> impl Future<Output = Result<(), HandleError>> {
        let (error, leaves) = self
            .0
            .change
            .borrow_mut()
            .take()
            .unwrap_or((None, Leaves::Same));
        self.leave(leaves);
        async move { error.map_or(Ok(()), Err) }
    }

    fn own_username(
        &self,
        _network: &NetworkId,
        _last: LastRenewal,
    ) -> impl Future<Output = Result<Option<OwnName>, HandleError>> {
        let held = if self.0.unreadable.get() {
            Err(HandleError::Busy)
        } else {
            Ok(self.0.held.borrow().clone())
        };
        async move { held }
    }

    fn node_answers(&self, _node: &str) -> impl Future<Output = Result<(), NotItself>> {
        self.0.asked_node.borrow_mut().push(Instant::now());
        let away = self.0.away.get();
        async move { away.map_or(Ok(()), Err) }
    }

    fn kept_node(&self) -> impl Future<Output = Result<Option<SavedNode>, NodeRefusal>> {
        let kept = self.0.kept.borrow().clone().transpose();
        let wait = self.0.kept_after.get();
        async move {
            tokio::time::sleep(wait).await;
            kept
        }
    }

    async fn says_of_account(&self, node: &str, _own: AccountKey) -> NodeSays {
        let asked = (node.to_owned(), Instant::now());
        self.0.asked_account.borrow_mut().push(asked);
        let answer = self.0.words.borrow().get(node).copied();
        let (says, wait) = answer.unwrap_or((NodeSays::NoAnswer, ANSWER_LIMIT));
        tokio::time::sleep(wait).await;
        says
    }

    fn publish_inbox(
        &self,
        _network: &NetworkId,
        _roles: &NodeRoles,
    ) -> impl Future<Output = Result<u8, HandleError>> {
        self.record(Call::PublishInbox);
        let failure = self.0.next_publish.borrow_mut().take();
        let work = self.0.opening.get();
        async move {
            if !work.is_zero() {
                tokio::time::sleep(work).await;
            }
            match failure {
                Some(error) => Err(error),
                None => Ok(INBOX),
            }
        }
    }

    async fn receive(
        &self,
        inbox: u8,
        window: Duration,
        interval: Duration,
    ) -> Result<InboxOutcome, HandleError> {
        self.record(Call::Receive {
            inbox,
            window,
            interval,
        });
        let _turn = self.0.owner.lock().await;
        let next = self.0.reads.borrow_mut().pop_front();
        match next {
            Some(answer) => answer,
            None if self.0.quiet.get() => {
                tokio::time::sleep(window).await;
                Err(HandleError::Sdk(SdkError::NothingReceived))
            }
            None => std::future::pending().await,
        }
    }

    fn confirm_delivered(&self, inbox: u8) -> impl Future<Output = Result<(), HandleError>> {
        self.record(Call::ConfirmDelivered(inbox));
        async { Ok(()) }
    }

    /// It takes no turn of the thread of the library: the profile is written also
    /// while a call waits for a node.
    fn store_unsent(
        &self,
        account: &AccountId,
        _network: &NetworkId,
        _text: OutgoingText,
        replaces: Option<HistoryRowId>,
    ) -> impl Future<Output = Result<HistoryRowId, HandleError>> + 'static + use<> {
        self.record(Call::StoreUnsent(key_of(account), replaces));
        let silent = self.0.store_silent.get();
        let failure = self.0.next_store.borrow_mut().take();
        async move {
            tokio::task::yield_now().await;
            if silent {
                std::future::pending::<()>().await;
            }
            failure.map_or(Ok(STORED), Err)
        }
    }

    async fn close(&self) -> Result<(), HandleError> {
        self.record(Call::Close);
        // The close ends later than it began: a quit that does not await it
        // leaves no `Closed` behind.
        tokio::time::sleep(Duration::from_millis(30)).await;
        self.record(Call::Closed);
        Ok(())
    }
}

/// Each call lets other work run first, as one to the thread of the library does.
impl Outbox for Recording {
    type Cursor = usize;

    async fn to_send(&self, cursor: Option<usize>) -> Result<Page<usize>, HandleError> {
        tokio::task::yield_now().await;
        self.record(Call::ToSend);
        let place = cursor.unwrap_or(0);
        let changes = self.0.list_changes.get();
        if place > 0 && changes > 0 {
            self.0.list_changes.set(changes - 1);
            return Err(HandleError::ToSendChanged);
        }
        let all = self.0.to_send.borrow();
        let page = all.iter().skip(place).take(1).copied().collect();
        Ok((page, Some(place + 1).filter(|next| *next < all.len())))
    }

    async fn poll(&self, _inbox: u8) -> Result<Option<InboxOutcome>, HandleError> {
        tokio::task::yield_now().await;
        self.record(Call::Poll);
        let _turn = self.0.owner.lock().await;
        if let Some(each) = self.0.flooded.get() {
            tokio::time::sleep(each).await;
            return Ok(Some(InboxOutcome::Control));
        }
        self.0.polls.borrow_mut().pop_front().unwrap_or(Ok(None))
    }

    async fn trust(&self, _contact: &AccountId) -> Result<Trust, ListFault> {
        tokio::task::yield_now().await;
        Ok(self.0.trust.get().unwrap_or(Trust::NotVerified))
    }

    async fn mailbox_failed(&self, _inbox: u8) -> Result<bool, HandleError> {
        tokio::task::yield_now().await;
        self.say_failed(&self.0.mailbox_silent)
    }

    async fn first_messages_failed(&self, _inbox: u8) -> Result<bool, HandleError> {
        tokio::task::yield_now().await;
        self.say_failed(&self.0.first_messages_silent)
    }

    async fn resend(&self, _inbox: u8, contact: Contact) -> Resent {
        tokio::task::yield_now().await;
        let key = key_of(&contact.account);
        self.record(Call::Resend(key));
        let step = self.0.during_resend.borrow_mut().take();
        if let Some(step) = step {
            step();
        }
        self.0
            .resends
            .borrow_mut()
            .get_mut(&key)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Resent::Nothing)
    }
}

impl History for Recording {
    async fn fullness(&self, own: &AccountId) -> Result<Fullness, HandleError> {
        tokio::task::yield_now().await;
        let (asked, answer) = self.0.history.borrow_mut().take().expect("a scripted read");
        assert!(asked == *own, "the read names another account");
        answer
    }

    async fn retention(&self) -> Result<Option<KeepNewest>, HandleError> {
        tokio::task::yield_now().await;
        Ok(None)
    }
}

/// [`account`] as the own account of a session, with the reserved names of the
/// client.
pub(in crate::backend::chat) fn own(byte: u8) -> Own {
    Own {
        id: account(byte),
        reserved: Reserved::standard().expect("the list of the library is valid"),
    }
}

/// An account id of the library, another one for each `byte`: no key of a
/// person, only bytes of the right form.
pub(in crate::backend::chat) fn account(byte: u8) -> AccountId {
    // The base point of the curve.
    let mut classical = [0; 33];
    classical[0] = 5;
    classical[1] = 9;
    AccountId::of(
        &IdentityPublicKey::from_serialized(&classical).expect("a canonical key"),
        &IdentityPqPublicKey::from_bytes(&[byte; 2592]).expect("the right length"),
    )
}
