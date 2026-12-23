// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port that change contacts, and the name of a row: the
//! confirm of the senders of a contact, and the names a row shows.
//!
//! The confirm is what turns a later message of a contact into a message with
//! a sender: the library names a sender only when it fetched the device list
//! of that account in this open of the profile. So every contact added from
//! its card is confirmed once, and one whose confirm failed is tried again on
//! the tick.
//!
//! The target of a confirm is the card the contact issued itself, when the
//! person added it from a pasted card in this session. The client builds no
//! contact card. A contact with no card of its own, one added by name or
//! listed from an earlier session, is not confirmed and its profile is not
//! fetched: only the send path makes a target of a held contact.

use pigeon_sdk::{AccountId, ContactCard, Handle, NodeRoles};

use super::account::Account;
use super::session::{SharedState, key_of};
use crate::port::chat::{AccountKey, ContactName};
use crate::text::names::first_visible;

/// The handle of the open account, for a call that only reads the profile, or
/// `None` before the first run handed it over.
pub(super) fn stored(shared: &SharedState) -> Option<Handle> {
    let state = shared.borrow();
    Some(state.session.as_ref()?.handle.clone())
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

/// The name the row of the contact `account` shows: see [`shown_name`].
/// `username` gives the username it was added by. It is asked only when no
/// signed name shows, since it can read the whole contact list.
pub(super) async fn name_of(
    handle: &Handle,
    account: &AccountId,
    username: impl AsyncFnOnce() -> Option<ContactName>,
    hex: &str,
) -> ContactName {
    let signed = match handle.contact_profile(account).await {
        Ok(Some(profile)) => Some(profile.display_name().to_owned()),
        Ok(None) | Err(_) => None,
    };
    let signed_shows = signed.as_deref().and_then(first_visible).is_some();
    let username = if signed_shows { None } else { username().await };
    shown_name(signed.as_deref(), username.as_ref(), hex)
}

/// The name a row shows: the name the contact signed, else the username it
/// was found by, else its hex `hex`. A signed name with no visible character
/// (empty, white space, direction controls, zero width characters) is none.
pub(super) fn shown_name(
    signed: Option<&str>,
    username: Option<&ContactName>,
    hex: &str,
) -> ContactName {
    match (
        signed.filter(|name| first_visible(name).is_some()),
        username,
    ) {
        (Some(name), _) => ContactName::chosen(name.to_owned()),
        (None, Some(username)) => username.clone(),
        (None, None) => ContactName::unnamed(hex.to_owned()),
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
    match local.filter(|name| first_visible(name).is_some()) {
        Some(local) => (ContactName::chosen(local.to_owned()), Some(known)),
        None => (known, None),
    }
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
    /// The contact has no card of its own this session holds: nothing was
    /// asked, and the tick has nothing to try.
    NoTarget,
}

/// Confirms the senders of the contact whose key is `key`: see
/// [`confirm_in_turn`].
pub(super) async fn confirm(shared: &SharedState, handle: &Handle, key: AccountKey) -> Confirm {
    confirm_in_turn(shared, key, async |card| {
        confirm_held(handle, key, Some(&card)).await
    })
    .await
}

/// Runs `ask`, the confirm of the contact `key` with its card, under the gate
/// of the inbox loop, and records what it came to: no read of the inbox comes
/// between the question and the record. The card is taken only then: a confirm
/// that waited behind the deletion of the contact finds none and asks nothing,
/// for the library stores the contact it asks for.
pub(super) async fn confirm_in_turn<A: Account>(
    shared: &SharedState<A>,
    key: AccountKey,
    ask: impl AsyncFnOnce(ContactCard) -> Confirm,
) -> Confirm {
    let gate = match shared.borrow().session.as_ref() {
        Some(session) => std::rc::Rc::clone(&session.loop_gate),
        None => return Confirm::Failed,
    };
    let _held = gate.lock().await;
    let card = shared
        .borrow()
        .session
        .as_ref()
        .and_then(|session| session.cards.get(&key).cloned());
    let outcome = match card {
        Some(card) => ask(card).await,
        None => Confirm::NoTarget,
    };
    record_confirm(shared, key, outcome);
    outcome
}

/// Confirms the senders of the contact whose key is `key`, with no gate: the
/// caller holds it. A contact that issued its own card is asked at the nodes
/// of that card; any other is not asked. Records nothing.
pub(super) async fn confirm_held(
    handle: &Handle,
    key: AccountKey,
    card: Option<&ContactCard>,
) -> Confirm {
    let proved = match card {
        Some(card) => handle.confirm_senders(card).await,
        // Not built yet: the messaging target of a held contact, for its confirm.
        None => return Confirm::NoTarget,
    };
    match proved {
        Ok(proved) if key_of(&proved) == key => Confirm::Done,
        Ok(_) => Confirm::OtherAccount,
        Err(_) => Confirm::Failed,
    }
}

/// Fetches the profile of the held contact, so its row shows the name it
/// signed: at the nodes of its own card. A fetch that fails leaves the hex in
/// its place.
pub(super) async fn fetch_name(handle: &Handle, card: Option<&ContactCard>) {
    if let Some(card) = card {
        let _ = handle.fetch_contact_profile(card).await;
    }
    // Not built yet: the messaging target of a held contact, for its profile fetch.
}

/// Records what the confirm of the contact `key` came to.
pub(super) fn record_confirm<A: Account>(
    shared: &SharedState<A>,
    key: AccountKey,
    outcome: Confirm,
) {
    let mut state = shared.borrow_mut();
    if let Some(session) = state.session.as_mut() {
        session.accounts.record(key, outcome);
        if outcome == Confirm::OtherAccount {
            session.cards.remove(&key);
        }
    }
}

/// Tries again every contact whose senders could not be confirmed.
pub(super) async fn confirm_again(shared: &SharedState, handle: &Handle) {
    let waiting = shared
        .borrow()
        .session
        .as_ref()
        .map(|session| session.accounts.waiting())
        .unwrap_or_default();
    for (key, _) in waiting {
        let _ = confirm(shared, handle, key).await;
    }
}

#[cfg(test)]
mod tests;
