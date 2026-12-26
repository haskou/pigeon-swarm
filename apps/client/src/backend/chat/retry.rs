// SPDX-License-Identifier: AGPL-3.0-only
//! The retries: which contacts still have something to send, and the step of
//! the tick that sends it again.
//!
//! - [`Due`] holds those contacts. The list of the library fills it when the
//!   account opens, after each message that was read and after an accept of a
//!   message request; a send marks its own contact. A contact leaves it when
//!   the library says that nothing is left, or when it is deleted. An error
//!   never takes one out.
//! - One pass tries one contact, in the order of the account bytes and never by
//!   name or last message: that order would tell the node who matters. One
//!   contact for each tick bounds what one unlock asks of a node; it does not
//!   hide which contacts have messages left. A silent node, the own one or one
//!   kept with a contact, holds up no contact after it.
//! - A pass reads the inbox to empty first and keeps the reads out until it is
//!   over. A copy can end by its age alone, and the confirmation that it arrived
//!   may still wait in the mailbox. A mailbox that gave no answer, or that does
//!   not run empty within one tick, allows no pass.
//! - A command of the person ends that read and does not wait for its answer; it
//!   waits for the confirm of a message that the read brought and for a resend. The
//!   pass ends with the read, and its contact is due at the next tick: commands that
//!   come faster than the node answers put it off as long as they go on. No read
//!   follows at the moment of the command, which the own node would see
//!   (`Shared::read_was_cut`), and the loop has the next one.
//! - A resend asks for the devices of the contact first, and that can find other
//!   keys. So the trust in the contact is read after each one, whatever it came
//!   to: a message that waits says then that it is paused.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::SystemTime;

use pigeon_sdk::{AccountId, HandleError, InboxOutcome};
use tokio::sync::{Mutex, MutexGuard};
use tokio::time::Instant;

use super::super::connector;
use super::account::Account;
use super::calls::Contact;
use super::commands::Commands;
use super::inbox::{self, Reader, Sources, leave_next_read_to_the_loop, turn_to_read};
use super::list::from_the_first_page;
use super::mapping::{InboxError, inbox_error};
use super::session::{SharedState, key_of};
use super::tick::PERIOD;
use super::timing::LONGEST_WAIT;
use super::trust::trust_found;
use crate::port::chat::{AccountKey, ListFault, Trust};

/// The calls of the retries on the open account.
pub(super) trait Outbox: Account {
    /// Where a page of the contacts with something to send starts.
    type Cursor: Copy;

    /// One page of the contacts with something to send, from `cursor` or from
    /// the first, and where the next page starts. No node is asked.
    fn to_send(
        &self,
        cursor: Option<Self::Cursor>,
    ) -> impl Future<Output = Result<Page<Self::Cursor>, HandleError>>;

    /// Reads `inbox` once; `None` when nothing in it is new.
    fn poll(
        &self,
        inbox: Self::Inbox,
    ) -> impl Future<Output = Result<Option<InboxOutcome>, HandleError>>;

    /// What the last reads of the two sources of `inbox` came to. No node is
    /// asked.
    fn sources(&self, inbox: Self::Inbox) -> impl Future<Output = Result<Sources, HandleError>>;

    /// Sends again what waits for `contact`, from `inbox`.
    fn resend(&self, inbox: Self::Inbox, contact: Contact) -> impl Future<Output = Resent>;

    /// The trust in `contact`, read from the store alone.
    fn trust(&self, contact: &AccountId) -> impl Future<Output = Result<Trust, ListFault>>;
}

/// The contacts of one page and where the next one starts, if there is one.
pub(super) type Page<C> = (Vec<AccountId>, Option<C>);

/// What a resend came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Resent {
    /// The library holds nothing more for the contact.
    Nothing,
    /// Something is left, with something to do at this time, if one is known.
    Left(Option<SystemTime>),
    /// Copies were left alone, for their confirmations may lie in an inbox that
    /// was not read to empty; with the next time to do something, if known.
    InboxFirst(Option<SystemTime>),
    /// No node answered, or the library took no call now. The library paces the
    /// next try by itself.
    Later,
    /// Any other refusal.
    Refused,
    /// The account is no contact any more.
    Gone,
    /// This device was removed from its account.
    DeviceRemoved,
}

/// A contact that is due.
struct Row {
    /// Its account.
    account: AccountId,
    /// The number of its newest mark. What a resend came to counts only when no
    /// newer mark was made since it was asked for.
    mark: u64,
    /// It is not tried before this time; `None` for the next pass.
    not_before: Option<SystemTime>,
}

/// The contacts with something to send. In memory only.
#[derive(Default)]
pub(super) struct Due {
    /// By key, so in the order of the account bytes.
    rows: BTreeMap<AccountKey, Row>,
    /// The number of the newest mark.
    marks: u64,
    /// The contact tried last: the next pass goes on after it.
    last: Option<AccountKey>,
    /// The list of the library was read since the last message was.
    listed: bool,
    /// This device was removed: nothing is tried any more.
    over: bool,
}

/// The contact a pass picked, and the number of its mark by then.
struct Picked {
    key: AccountKey,
    account: AccountId,
    mark: u64,
}

impl Due {
    /// Something was queued for `account`, or is about to be: it is tried at the
    /// next pass, whatever an earlier report said.
    pub(super) fn mark(&mut self, account: AccountId) {
        self.marks += 1;
        let row = Row {
            account,
            mark: self.marks,
            not_before: None,
        };
        self.rows.insert(key_of(&account), row);
    }

    /// Ends the wait of `key`, if it is due: what held its messages is gone.
    pub(super) fn lift(&mut self, key: AccountKey) {
        if let Some(account) = self.rows.get(&key).map(|row| row.account) {
            self.mark(account);
        }
    }

    /// A message was read. What it queued, a confirmation for one, is found in
    /// the list of the library; its sender is known by `from`, if at all.
    pub(super) fn heard(&mut self, from: Option<AccountId>) {
        self.listed = false;
        if let Some(from) = from {
            self.mark(from);
        }
    }

    /// Lets go of the deleted contact `key`.
    pub(super) fn forget(&mut self, key: AccountKey) {
        self.rows.remove(&key);
    }

    /// Ends all retries: this device was removed from its account.
    fn end(&mut self) {
        self.rows.clear();
        self.over = true;
    }

    /// The contacts that are due, in their order.
    #[cfg(test)]
    pub(super) fn keys(&self) -> Vec<AccountKey> {
        self.rows.keys().copied().collect()
    }

    /// Adds the contacts of `listed` that are missing.
    fn add_missing(&mut self, listed: Vec<AccountId>) {
        for account in listed {
            if !self.rows.contains_key(&key_of(&account)) {
                self.mark(account);
            }
        }
    }

    /// The next contact whose time has come at `now`: the first one after the
    /// contact tried last, or the first of all.
    fn next(&self, now: SystemTime) -> Option<AccountKey> {
        let mut ready = self
            .rows
            .iter()
            .filter(|(_, row)| is_over(row.not_before, now))
            .map(|(key, _)| *key);
        let first = ready.next()?;
        match self.last {
            Some(last) if first <= last => Some(ready.find(|key| *key > last).unwrap_or(first)),
            _ => Some(first),
        }
    }

    /// Picks `key`, which the pass tries now; `None` when it is not due any
    /// more.
    fn pick(&mut self, key: AccountKey) -> Option<Picked> {
        let row = self.rows.get(&key)?;
        self.last = Some(key);
        Some(Picked {
            key,
            account: row.account,
            mark: row.mark,
        })
    }

    /// Takes what the resend of `picked` came to, at `now`.
    fn settle(&mut self, picked: &Picked, resent: Resent, now: SystemTime) {
        if resent == Resent::DeviceRemoved {
            self.end();
            return;
        }
        let Some(row) = self.rows.get_mut(&picked.key) else {
            return;
        };
        if row.mark != picked.mark {
            return;
        }
        match resent {
            Resent::Nothing | Resent::Gone => {
                self.rows.remove(&picked.key);
            }
            Resent::Left(next) | Resent::InboxFirst(next) => {
                row.not_before = Some(wait_until(next, now));
            }
            Resent::Refused => row.not_before = Some(wait_until(None, now)),
            Resent::Later | Resent::DeviceRemoved => {}
        }
    }
}

/// When a contact with something left is tried again: at the time of the
/// report, and at the longest wait from `now` at the latest. A report with no
/// time to come says that no try helps now (sending is paused, or a key is
/// missing), so it waits as long: each try names the contact to a node.
fn wait_until(next: Option<SystemTime>, now: SystemTime) -> SystemTime {
    let longest = now.checked_add(LONGEST_WAIT).unwrap_or(now);
    match next {
        Some(next) if next > now => next.min(longest),
        _ => longest,
    }
}

/// Whether a wait to `not_before` is over at `now`. No wait is longer than
/// [`LONGEST_WAIT`]: one that seems longer means that the clock was set back.
fn is_over(not_before: Option<SystemTime>, now: SystemTime) -> bool {
    not_before.is_none_or(|end| {
        end.duration_since(now)
            .map_or(true, |left| left.is_zero() || left > LONGEST_WAIT)
    })
}

/// The time by the clock of the system.
fn now() -> SystemTime {
    connector::clock().now()
}

/// What a pass works with, copied out of the session.
struct Open<A: Outbox> {
    account: A,
    inbox: A::Inbox,
    gate: Rc<Mutex<()>>,
    commands: Commands,
}

/// Why the inbox was not read to empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unread {
    /// A command of the person ended the read.
    Cut,
    /// A read failed, the mailbox gave no answer, or the inbox does not run empty.
    Failed(InboxError),
}

/// The open account, or `None` with no inbox, with no node (the account of a
/// removed device, which is read only) or once the retries are over.
fn open_of<A: Outbox>(shared: &SharedState<A>) -> Option<Open<A>> {
    let state = shared.borrow();
    let session = state.session.as_ref()?;
    if session.due.over || session.node.is_none() {
        return None;
    }
    Some(Open {
        account: session.handle.clone(),
        inbox: session.rid?,
        gate: Rc::clone(&session.loop_gate),
        commands: state.commands.clone(),
    })
}

/// Runs `change` on the contacts that are due; `None` with no account.
fn with_due<A: Account, T>(
    shared: &SharedState<A>,
    change: impl FnOnce(&mut Due) -> T,
) -> Option<T> {
    let mut state = shared.borrow_mut();
    state
        .session
        .as_mut()
        .map(|session| change(&mut session.due))
}

/// A step of the tick: one contact with something to send gets it sent again.
/// A pass that cannot run leaves everything for the next tick. After one that a
/// command ended, this ends when the next read is due, which the loop has: the ticks
/// after a long pass are counted from its end, never from the command.
pub(super) async fn resend_waiting<A: Outbox>(shared: &SharedState<A>) {
    let Some(open) = open_of(shared) else {
        return;
    };
    match pass(shared, &open).await {
        Err(Unread::Failed(InboxError::DeviceRemoved)) => {
            with_due(shared, Due::end);
        }
        Err(Unread::Cut) => {
            leave_next_read_to_the_loop(shared).await;
        }
        Ok(()) | Err(Unread::Failed(_)) => {}
    }
}

/// One pass. The error is the one of the read that ended it.
async fn pass<A: Outbox>(shared: &SharedState<A>, open: &Open<A>) -> Result<(), Unread> {
    if with_due(shared, |due| due.listed) == Some(false) {
        list_missing(shared, open).await;
    }
    let ready = with_due(shared, |due| due.next(now())).flatten();
    if ready.is_none() {
        return Ok(());
    }
    let held = read_to_empty(shared, open).await?;
    // Chosen only now: what was read, and a deletion this pass waited behind,
    // count.
    let Some(key) = with_due(shared, |due| due.next(now())).flatten() else {
        return Ok(());
    };
    let resent = resend_to(shared, open, key).await;
    drop(held);
    if matches!(resent, Some(Resent::InboxFirst(_))) {
        // Something came between: read it, then try the same contact once more,
        // and only once. Its wait began above and holds when the inbox does not
        // run empty, or when that try comes to the same. A command ends that wait.
        let read = read_to_empty(shared, open).await;
        if matches!(read, Err(Unread::Cut)) {
            with_due(shared, |due| due.lift(key));
        }
        let _held = read?;
        resend_to(shared, open, key).await;
    }
    Ok(())
}

/// Reads the list of the library, when a message was read since the last time,
/// and adds the contacts that are missing. It holds the gate, as a deletion
/// does, so no contact comes back that was deleted meanwhile. A list that
/// cannot be read is read at the next tick.
async fn list_missing<A: Outbox>(shared: &SharedState<A>, open: &Open<A>) {
    let _held = open.gate.lock().await;
    // Set before the read: a message that comes during it asks for another.
    with_due(shared, |due| due.listed = true);
    let read = all_to_send(&open.account).await;
    with_due(shared, |due| match read {
        Ok(listed) => due.add_missing(listed),
        Err(_) => due.listed = false,
    });
}

/// Every contact the library lists, read again from the first page when the
/// list changed under the read.
async fn all_to_send<A: Outbox>(account: &A) -> Result<Vec<AccountId>, HandleError> {
    let read = async || {
        let mut all = Vec::new();
        let mut cursor = None;
        loop {
            let (page, next) = account.to_send(cursor).await?;
            all.extend(page);
            if next.is_none() {
                return Ok(all);
            }
            cursor = next;
        }
    };
    let changed = |error: &HandleError| matches!(error, HandleError::ToSendChanged);
    from_the_first_page(read, changed).await
}

/// Reads the inbox until nothing in it is new, and gives the gate of its loop,
/// still held since that last read. Each message goes the way of the loop, with
/// the gate free in between. An inbox that still gives messages after the period
/// of a tick is left to the loop.
///
/// A command of the person ends the read as soon as it has to wait, also at a silent
/// node (`a_command_ends_the_read_before_a_resend_and_the_contact_stays_due`), and
/// nothing else does: a slow line may answer late. The library gives what that
/// read brings to the next one, which waits for the clock of all reads
/// (`the_read_after_one_that_a_command_ended_starts_at_the_end_of_a_window`).
async fn read_to_empty<'gate, A: Outbox>(
    shared: &SharedState<A>,
    open: &'gate Open<A>,
) -> Result<MutexGuard<'gate, ()>, Unread> {
    let end = Instant::now() + PERIOD;
    loop {
        let held = turn_to_read(shared, &open.gate, Reader::Retries).await;
        let began = Instant::now();
        let read = tokio::select! {
            biased;
            read = open.account.poll(open.inbox) => read,
            () = open.commands.one_runs() => {
                // Before the gate is free, for the loop may wait for it.
                shared.borrow_mut().read_was_cut(began);
                return Err(Unread::Cut);
            }
        };
        match read {
            Ok(Some(outcome)) => {
                inbox::deliver(shared, &open.account, open.inbox, outcome).await;
                if Instant::now() >= end {
                    return Err(Unread::Failed(InboxError::Busy));
                }
            }
            Ok(None) => {
                // A mailbox that failed, or gave no answer yet, gives no message
                // either, and the confirmation of a copy may still wait in it.
                return match open.account.sources(open.inbox).await {
                    Ok(sources) if sources.mailbox_answered() => Ok(held),
                    Ok(_) => Err(Unread::Failed(InboxError::Unreachable)),
                    Err(error) => Err(Unread::Failed(inbox_error(&error))),
                };
            }
            Err(error) => return Err(Unread::Failed(inbox_error(&error))),
        }
    }
}

/// Sends again what waits for `key`, takes what came of it and reads the trust in
/// the contact; `None` when it is not due any more. The caller holds the gate.
async fn resend_to<A: Outbox>(
    shared: &SharedState<A>,
    open: &Open<A>,
    key: AccountKey,
) -> Option<Resent> {
    let (picked, contact) = {
        let mut state = shared.borrow_mut();
        let session = state.session.as_mut()?;
        let node = session.node.clone()?;
        let picked = session.due.pick(key)?;
        let contact = Contact {
            account: picked.account,
            node,
        };
        (picked, contact)
    };
    let resent = open.account.resend(open.inbox, contact).await;
    with_due(shared, |due| {
        due.settle(&picked, resent, now());
    });
    if resent != Resent::Gone
        && let Ok(trust) = open.account.trust(&picked.account).await
    {
        trust_found(shared, key, trust);
    }
    Some(resent)
}

#[cfg(test)]
mod tests;
