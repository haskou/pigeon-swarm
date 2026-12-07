// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port that read or change contacts: the contact list,
//! and the confirm of the senders of a contact.
//!
//! The confirm is what turns a later message of a contact into a message with
//! a sender: the library names a sender only when it fetched the device list
//! of that account in this open of the profile. So every contact added from
//! its card is confirmed once, and one whose confirm failed is tried again on
//! the tick.
//!
//! The target of a confirm is the card the contact issued itself, when the
//! person added it from a pasted card. The client builds no contact card, and
//! the library makes no target of a held contact yet (PS-1837): a contact with
//! no card it issued is not confirmed and its profile is not fetched (ruling
//! G1).
//!
//! The account library has no read of the stored contact list yet (PS-1815):
//! the list holds the contacts added or heard in this session, in memory, in
//! the order they came.

use pigeon_sdk::{AccountId, ContactCard, Handle, NodeRoles, lowercase_hex};

use super::mapping::{list_fault, trust};
use super::session::{SharedState, key_of, route_of};
use crate::port::chat::{AccountHex, AccountKey, ContactLine, ContactName, ContactPage, ListFault};

/// The handle and the node of the open account, or `None` before the first
/// run handed it over.
pub(super) fn base(shared: &SharedState) -> Option<(Handle, String)> {
    let state = shared.borrow();
    let session = state.session.as_ref()?;
    Some((session.handle.clone(), session.node.clone()))
}

/// The node roles of the one node of the account.
pub(super) fn roles_of(node: &str) -> Option<NodeRoles> {
    NodeRoles::choose(&[node.to_owned()]).ok()
}

/// The port call `contacts`.
pub(super) async fn contacts(shared: &SharedState) -> Result<ContactPage, ListFault> {
    let (handle, _) = base(shared).ok_or(ListFault::Unclassified)?;
    read_contacts(shared, &handle).await
}

/// The contacts of this session, in the order they came, each with the name
/// it signed, the trust the library stores and its route.
pub(super) async fn read_contacts(
    shared: &SharedState,
    handle: &Handle,
) -> Result<ContactPage, ListFault> {
    // TODO(PS-1815): the stored contact list; the account library has no read of it yet.
    let held = shared
        .borrow()
        .session
        .as_ref()
        .map(|session| session.accounts.listed())
        .ok_or(ListFault::Unclassified)?;
    let mut rows = Vec::with_capacity(held.len());
    for (key, account) in held {
        rows.push(line_of(shared, handle, key, &account).await?);
    }
    // The count of unreadable contacts is one of the stored list.
    Ok(ContactPage {
        rows,
        unreadable: 0,
    })
}

/// The line of the contact `account`, whose key is `key`. A trust that
/// cannot be read pauses sending; a closed account fails the list.
async fn line_of(
    shared: &SharedState,
    handle: &Handle,
    key: AccountKey,
    account: &AccountId,
) -> Result<ContactLine, ListFault> {
    let read = match handle.contact_trust(account).await {
        Ok(read) => Some(read),
        Err(error) => match list_fault(&error) {
            ListFault::Closed => return Err(ListFault::Closed),
            ListFault::Store | ListFault::Unclassified => None,
        },
    };
    let hex = lowercase_hex(account.as_bytes());
    let name = name_of(shared, handle, key, account, &hex).await;
    Ok(ContactLine {
        account: key,
        name,
        hex: AccountHex::new(hex),
        trust: trust(read),
        route: route_of(shared, key),
    })
}

/// The name the row of the contact `account` shows: see [`shown_name`]. The
/// username is the one the person found it by in this session.
pub(super) async fn name_of(
    shared: &SharedState,
    handle: &Handle,
    key: AccountKey,
    account: &AccountId,
    hex: &str,
) -> ContactName {
    let username = shared
        .borrow()
        .session
        .as_ref()
        .and_then(|session| session.usernames.get(&key).cloned());
    let signed = match handle.contact_profile(account).await {
        Ok(Some(profile)) => Some(profile.display_name().to_owned()),
        Ok(None) | Err(_) => None,
    };
    shown_name(signed.as_deref(), username.as_ref(), hex)
}

/// The name a row shows: the name the contact signed, else the username it
/// was found by, else its hex `hex`. An empty signed name is none.
fn shown_name(signed: Option<&str>, username: Option<&ContactName>, hex: &str) -> ContactName {
    match (signed.filter(|name| !name.is_empty()), username) {
        (Some(name), _) => ContactName::chosen(name.to_owned()),
        (None, Some(username)) => username.clone(),
        (None, None) => ContactName::unnamed(hex.to_owned()),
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
    /// The contact issued no card this session holds, and the library makes
    /// no target of a held contact yet (PS-1837): nothing was asked, and the
    /// tick has nothing to try.
    NoTarget,
}

/// Confirms the senders of the contact whose key is `key`, under the gate of
/// the inbox loop: no read of the inbox comes between the question and the
/// record.
pub(super) async fn confirm(shared: &SharedState, handle: &Handle, key: AccountKey) -> Confirm {
    let Some((gate, card)) = shared.borrow().session.as_ref().map(|session| {
        (
            std::rc::Rc::clone(&session.loop_gate),
            session.cards.get(&key).cloned(),
        )
    }) else {
        return Confirm::Failed;
    };
    let outcome = {
        let _held = gate.lock().await;
        confirm_held(handle, key, card.as_ref()).await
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
        // TODO(PS-1837): the messaging target of a held contact, for its confirm.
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
    // TODO(PS-1837): the messaging target of a held contact, for its profile fetch.
}

/// Records what the confirm of the contact `key` came to.
pub(super) fn record_confirm(shared: &SharedState, key: AccountKey, outcome: Confirm) {
    let mut state = shared.borrow_mut();
    if let Some(session) = state.session.as_mut() {
        session.accounts.record(key, outcome);
        if outcome == Confirm::OtherAccount {
            session.cards.remove(&key);
            session.usernames.remove(&key);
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
