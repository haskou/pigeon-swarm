// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port that change contacts, and the name of a row: the
//! confirm of the senders of a contact, and the names a row shows.
//!
//! The confirm is what turns a later message of a contact into a message with
//! a sender: the library names a sender only when it fetched the device list
//! of that account in this open of the profile. So every contact is confirmed
//! once when it is added, and one whose confirm failed is tried again on the
//! tick after waits that grow ([`NewTries`]). A contact of an earlier session
//! is confirmed by the next send to it: neither the open nor the list asks a
//! node of a contact.
//!
//! The confirm and the fetch of a profile go to the target the library makes
//! of the contact at that call ([`target_for`]). No target is kept, and the
//! client does not know which nodes it names. The profile of a contact is
//! fetched once in an open ([`fetch_once`]), when the contact is added or its
//! request accepted, or when its details are shown first.

use std::time::Duration;

use pigeon_sdk::error::SdkError;
use pigeon_sdk::linking_code::CheckCode;
use pigeon_sdk::{AccountId, Handle, HandleError, NetworkId, NodeRoles, PublicProfile};
use tokio::time::Instant;

use super::account::Account;
use super::reserved::Reserved;
use super::session::{SharedState, key_of, number_of};
use super::talk::target_for;
use super::timing::rest_after;
use crate::port::chat::{AccountKey, ChatEvent, ContactName, drawn_name, shown_name, signed_name};

/// The handle of the open account, for a call that only reads the profile, or
/// `None` before the first run handed it over.
pub(super) fn stored<A: Account>(shared: &SharedState<A>) -> Option<A> {
    let state = shared.borrow();
    Some(state.session.as_ref()?.handle.clone())
}

/// What `read`, a port call that reads the profile of the open account, came to,
/// or `closed` when no account is open before it or at its end.
pub(super) async fn of_the_open_account<A: Account, T, F: Copy>(
    shared: &SharedState<A>,
    closed: F,
    read: impl AsyncFnOnce(A) -> Result<T, F>,
) -> Result<T, F> {
    let handle = stored(shared).ok_or(closed)?;
    let answer = read(handle).await;
    // The account may have gone meanwhile, whatever the read says then.
    stored(shared).map_or(Err(closed), |_| answer)
}

/// The handle and the node of the open account, for a call that asks a node,
/// or `None` before the first run handed it over and for an account that is
/// read only.
pub(super) fn base(shared: &SharedState) -> Option<(Handle, String)> {
    let state = shared.borrow();
    let session = state.session.as_ref()?;
    Some((session.handle.clone(), session.node.clone()?))
}

/// The node roles of the one node of the account.
pub(super) fn roles_of(node: &str) -> Option<NodeRoles> {
    NodeRoles::choose(&[node.to_owned()]).ok()
}

/// The reserved names of the open account, or `None` before the first run handed
/// it over.
pub(super) fn reserved(shared: &SharedState) -> Option<Reserved> {
    let state = shared.borrow();
    Some(state.session.as_ref()?.reserved.clone())
}

/// The name the row of the contact `account` shows: see [`shown_name`].
/// `username` gives the username it was added by. It is asked only when no
/// signed name shows, since it is one more read of the store.
pub(super) async fn name_of(
    handle: &Handle,
    reserved: &Reserved,
    account: &AccountId,
    username: impl AsyncFnOnce() -> Option<ContactName>,
) -> ContactName {
    let profile = handle.contact_profile(account).await.ok().flatten();
    let signed = profile.as_ref().map(PublicProfile::display_name);
    known_by(signed, reserved, account, username).await
}

/// [`name_of`] the contact whose profile gives the display name `signed`.
async fn known_by(
    signed: Option<&str>,
    reserved: &Reserved,
    account: &AccountId,
    username: impl AsyncFnOnce() -> Option<ContactName>,
) -> ContactName {
    let make = |text: &str| reserved.chosen(text, &CheckCode::of(account));
    match signed.and_then(|text| signed_name(text, make)) {
        Some(name) => name,
        None => shown_name(None, make, username().await.as_ref(), &number_of(account)),
    }
}

/// The name a row shows and the name the contact chose, from the name the
/// user gave (`local`) and the name the contact is known by (`known`): the
/// name of the user comes first, and the other stays beside it. A name of the
/// user that draws nothing is no name.
pub(super) fn names_of(
    local: Option<&str>,
    known: ContactName,
) -> (ContactName, Option<ContactName>) {
    match local.and_then(drawn_name) {
        Some(local) => (local, Some(known)),
        None => (known, None),
    }
}

/// Whom a call to the nodes of a contact goes to: its account, and the node of
/// this account. The library makes the target of the two at the call.
pub(super) struct Contact {
    /// The account of the contact.
    pub(super) account: AccountId,
    /// The node of this account.
    pub(super) node: String,
}

/// The contact `key` of the session, or `None` for one that is not held any
/// more and for an account that is read only.
fn contact_of<A: Account>(shared: &SharedState<A>, key: AccountKey) -> Option<Contact> {
    let state = shared.borrow();
    let session = state.session.as_ref()?;
    Some(Contact {
        account: *session.accounts.get(&key)?,
        node: session.node.clone()?,
    })
}

/// What a confirm of the senders of a contact came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Confirm {
    /// The node proved the account and its devices are recorded.
    Done,
    /// The confirm did not finish: the tick tries again.
    Failed,
    /// The node proved another account than the one asked for: the contact is
    /// not shown, and nothing is recorded under its key.
    OtherAccount,
    /// The account is no contact any more, or this account is read only:
    /// nothing was asked, and the tick has nothing to try.
    NoTarget,
}

/// Runs `ask`, the confirm of the contact `key`, under the gate of the inbox
/// loop, and records what it came to: no read of the inbox comes between the
/// question and the record. The contact is taken only then: a confirm that
/// waited behind the deletion of the contact finds none and asks nothing, for
/// the library stores the contact it asks for.
pub(super) async fn confirm_in_turn<A: Account>(
    shared: &SharedState<A>,
    key: AccountKey,
    ask: impl AsyncFnOnce(Contact) -> Confirm,
) -> Confirm {
    let gate = match shared.borrow().session.as_ref() {
        Some(session) => std::rc::Rc::clone(&session.loop_gate),
        None => return Confirm::Failed,
    };
    let _held = gate.lock().await;
    let outcome = confirm_held(shared, key, ask).await;
    record_confirm(shared, key, outcome);
    outcome
}

/// Runs `ask`, the confirm of the contact `key`, with no gate: the caller holds
/// it. Records nothing.
pub(super) async fn confirm_held<A: Account>(
    shared: &SharedState<A>,
    key: AccountKey,
    ask: impl AsyncFnOnce(Contact) -> Confirm,
) -> Confirm {
    match contact_of(shared, key) {
        Some(contact) => ask(contact).await,
        None => Confirm::NoTarget,
    }
}

/// The library asks the nodes of `contact` for its devices.
pub(super) async fn confirm_senders(handle: &Handle, contact: Contact) -> Confirm {
    let Some(roles) = roles_of(&contact.node) else {
        return Confirm::NoTarget;
    };
    let target = match target_for(handle, &contact.account, &roles).await {
        Ok(target) => target,
        Err(HandleError::Sdk(SdkError::ProfileNotAContact)) => return Confirm::NoTarget,
        Err(_) => return Confirm::Failed,
    };
    match handle.confirm_senders(&NetworkId::public(), &target).await {
        Ok(proved) if key_of(&proved) == key_of(&contact.account) => Confirm::Done,
        Ok(_) => Confirm::OtherAccount,
        Err(_) => Confirm::Failed,
    }
}

/// Runs `ask`, the fetch of the profile of the contact `key`, unless it ran in
/// this open already: each fetch tells the nodes of the contact that this
/// person is there. An add and an accept count as a new contact. A fetch that
/// failed is not run again either. Gives whether it ran.
pub(super) async fn fetch_once<A: Account>(
    shared: &SharedState<A>,
    key: AccountKey,
    ask: impl AsyncFnOnce(Contact),
) -> bool {
    let Some(contact) = contact_of(shared, key) else {
        return false;
    };
    let first = shared
        .borrow_mut()
        .session
        .as_mut()
        .is_some_and(|session| session.fetched.insert(key));
    if first {
        ask(contact).await;
    }
    first
}

/// The library asks the nodes of `contact` for its profile and keeps it, so the
/// row shows the name the contact chose. A fetch that fails leaves the row as it
/// is.
pub(super) async fn fetch_profile(handle: &Handle, contact: Contact) {
    let Some(roles) = roles_of(&contact.node) else {
        return;
    };
    if let Ok(target) = target_for(handle, &contact.account, &roles).await {
        let _ = handle
            .fetch_contact_profile(&NetworkId::public(), &target)
            .await;
    }
}

/// Records what the confirm of the contact `key` came to. One that proved
/// another account changes the row of the contact, so the UI is told to read
/// the list again.
pub(super) fn record_confirm<A: Account>(
    shared: &SharedState<A>,
    key: AccountKey,
    outcome: Confirm,
) {
    let mut state = shared.borrow_mut();
    if let Some(session) = state.session.as_mut() {
        session.accounts.record(key, outcome);
        if outcome == Confirm::OtherAccount {
            state.emit(ChatEvent::ContactsChanged);
        }
    }
}

/// The new tries of the confirms that failed, one contact at a time and each in
/// its turn: a contact with silent nodes keeps no other one waiting for ever.
///
/// Each contact waits 30 seconds after its first failure and twice as long
/// after each later one, 16 minutes at most: the session keeps that wait. After
/// a try that failed no contact is tried for [`rest_after`] the time the try
/// took either, so silent nodes leave the library free for the person most of
/// the time. The wait for the gate of the inbox loop is not part of that time.
#[derive(Default)]
pub(super) struct NewTries {
    /// The contact tried last: the one after it is next.
    last: Option<AccountKey>,
    /// No confirm is tried before this.
    rest_until: Option<Instant>,
}

impl NewTries {
    /// Tries the next contact whose wait is over with `ask`, its confirm. Does
    /// nothing while the rest lasts, or when there is no such contact.
    pub(super) async fn next<A: Account>(
        &mut self,
        shared: &SharedState<A>,
        ask: impl AsyncFnOnce(Contact) -> Confirm,
    ) {
        if self.rest_until.is_some_and(|until| Instant::now() < until) {
            return;
        }
        let Some(key) = self.turn(shared) else {
            return;
        };
        self.last = Some(key);
        let mut took = Duration::ZERO;
        let outcome = confirm_in_turn(shared, key, async |contact| {
            let start = Instant::now();
            let outcome = ask(contact).await;
            took = start.elapsed();
            outcome
        })
        .await;
        if outcome == Confirm::Failed {
            self.rest_until = Instant::now().checked_add(rest_after(took));
        }
    }

    /// The contact whose wait is over after the last one tried, or the first one.
    fn turn<A: Account>(&self, shared: &SharedState<A>) -> Option<AccountKey> {
        let state = shared.borrow();
        let accounts = &state.session.as_ref()?.accounts;
        accounts.next_to_confirm(self.last, Instant::now())
    }
}

#[cfg(test)]
mod tests;
