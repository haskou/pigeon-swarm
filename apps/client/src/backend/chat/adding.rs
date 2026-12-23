// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port that add a contact: the own card, the search by
//! username or full username, the read of a pasted card, and the two adds.
//!
//! Nothing the UI hands back is trusted as an account: a search keeps the
//! entries it found and a read keeps the card it read, and an add names one
//! of them by its key. An add the runtime cannot match is refused as gone.
//!
//! An add and the confirm of the senders that follows it hold the gate of the
//! inbox loop together: no read of the inbox comes between the record of the
//! contact and the record of its devices.
//!
//! The card a contact issued itself is kept in memory for the session, for
//! the confirm and the fetch of the profile. A contact added by name has no
//! card: it is not confirmed and its profile is not fetched, and nothing here
//! sends to it; the send path writes to it at the target the library makes of
//! it.

use pigeon_sdk::messenger::AddedContact;
use pigeon_sdk::profile::username::{AccountHandle, HandleLookup, LookedUp};
use pigeon_sdk::{ContactCard, Handle, LocalContactName, NodeRoles, lowercase_hex};

use super::super::connector;
use super::calls::{
    Confirm, base, confirm_held, fetch_name, name_of, names_of, record_confirm, roles_of,
};
use super::list::stored_username;
use super::mapping::{add_fault, card_fault, find_fault, paste_fault, trust_read};
use super::session::{SharedState, key_of, route_of};
use crate::port::chat::{
    AccountHex, AccountKey, AddFault, Added, CardFault, CardFound, CardText, ContactLine,
    ContactName, FindFault, Found, PasteFault, PastedCard, Route, SafetyNumber, SearchText,
};

/// The port call `own_card`.
pub(super) async fn own_card(shared: &SharedState) -> Result<CardText, CardFault> {
    let (handle, node) = base(shared).ok_or(CardFault::NotOpen)?;
    let roles = roles_of(&node).ok_or(CardFault::Unclassified)?;
    let card = handle
        .contact_card(&roles)
        .await
        .map_err(|error| card_fault(&error))?;
    Ok(CardText::new(card.to_text()))
}

/// What a search asks the library for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked<'a> {
    /// The holder of a full username, as typed: the one reader of that form
    /// is the library.
    Full(&'a str),
    /// The accounts of a username, without the spaces around it.
    Name(&'a str),
}

/// What the search `typed` asks for: only a full username has a `#`.
fn asked_of(typed: &SearchText) -> Asked<'_> {
    let text = typed.as_text();
    if text.contains('#') {
        Asked::Full(text)
    } else {
        Asked::Name(text.trim())
    }
}

/// The accounts that hold a full username now. An account that withdrew it is
/// not one: nobody has that username, and the library adds no such account.
fn holders(lookup: HandleLookup) -> Vec<AccountHandle> {
    let HandleLookup::Accounts(accounts) = lookup else {
        return Vec::new();
    };
    accounts
        .into_iter()
        .filter_map(|account| match account {
            LookedUp::Found(entry) => Some(entry),
            _ => None,
        })
        .collect()
}

/// The port call `search`.
pub(super) async fn search(
    shared: &SharedState,
    typed: &SearchText,
) -> Result<Vec<Found>, FindFault> {
    let (handle, node) = base(shared).ok_or(FindFault::Closed)?;
    let network = connector::public_network().ok_or(FindFault::Unclassified)?;
    let roles = roles_of(&node).ok_or(FindFault::Unclassified)?;
    let entries = match asked_of(typed) {
        Asked::Full(text) => handle
            .find_full_handle(&network, &roles, text)
            .await
            .map(holders),
        Asked::Name(name) => handle.search_usernames(&network, &roles, name).await,
    }
    .map_err(|error| find_fault(&error))?;
    let found = entries.iter().map(found_of).collect();
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.last_search = entries;
    }
    Ok(found)
}

/// The line of a search for `entry`.
fn found_of(entry: &AccountHandle) -> Found {
    Found {
        account: AccountKey::new(entry.account_id),
        username: ContactName::chosen(entry.name.as_str().to_owned()),
        hex: AccountHex::new(lowercase_hex(&entry.account_id)),
    }
}

/// The card a pasted `text` is the text form of. The text goes to the text
/// reader of the account library as it was pasted: its size limit, its prefix
/// and its one canonical spelling are the library's, and this is the one place
/// in the client that reads a card text.
pub(super) fn card_of_text(text: &str) -> Result<ContactCard, PasteFault> {
    ContactCard::from_text(text).map_err(paste_fault)
}

/// The port call `read_card`.
pub(super) fn read_card(
    shared: &SharedState,
    pasted: &PastedCard,
) -> Result<CardFound, PasteFault> {
    let card = card_of_text(pasted.as_text())?;
    let account = *card.account_bytes();
    let mut state = shared.borrow_mut();
    let session = state.session.as_mut().ok_or(PasteFault::Closed)?;
    session.last_card = Some(card);
    Ok(CardFound {
        account: AccountKey::new(account),
        hex: AccountHex::new(lowercase_hex(&account)),
    })
}

/// What an add works with: the handle, the roles of its node, and the gate
/// of the inbox loop.
struct Base {
    handle: Handle,
    roles: NodeRoles,
    gate: std::rc::Rc<tokio::sync::Mutex<()>>,
}

/// The base of an add, and what `pick` takes out of the session.
fn base_with<T>(
    shared: &SharedState,
    pick: impl FnOnce(&super::session::ChatSession) -> Option<T>,
) -> Result<(Base, T), AddFault> {
    let state = shared.borrow();
    let session = state.session.as_ref().ok_or(AddFault::Closed)?;
    let roles = session
        .node
        .as_deref()
        .and_then(roles_of)
        .ok_or(AddFault::Unclassified)?;
    let picked = pick(session).ok_or(AddFault::Gone)?;
    let base = Base {
        handle: session.handle.clone(),
        roles,
        gate: std::rc::Rc::clone(&session.loop_gate),
    };
    Ok((base, picked))
}

/// The port call `add_found`: the account `key` of the last search.
pub(super) async fn add_found(shared: &SharedState, key: AccountKey) -> Result<Added, AddFault> {
    let (base, entry) = base_with(shared, |session| {
        session
            .last_search
            .iter()
            .find(|entry| AccountKey::new(entry.account_id) == key)
            .cloned()
    })?;
    let added = {
        let _held = base.gate.lock().await;
        let added = base
            .handle
            .add_contact_from_entry(&entry, &base.roles)
            .await
            .map_err(|error| add_fault(&error))?;
        hold(shared, &base, key, &added, None).await?;
        added
    };
    fetch_name(&base.handle, None).await;
    let username = ContactName::chosen(entry.name.as_str().to_owned());
    let route = route_of(shared, key);
    finish(&base.handle, key, &added, Some(username), route).await
}

/// The port call `add_card`: the account `key` of the last card read.
pub(super) async fn add_card(shared: &SharedState, key: AccountKey) -> Result<Added, AddFault> {
    let (base, card) = base_with(shared, |session| {
        session
            .last_card
            .clone()
            .filter(|card| AccountKey::new(*card.account_bytes()) == key)
    })?;
    let added = {
        let _held = base.gate.lock().await;
        let added = base
            .handle
            .add_contact(&card)
            .await
            .map_err(|error| add_fault(&error))?;
        hold(shared, &base, key, &added, Some(&card)).await?;
        added
    };
    fetch_name(&base.handle, Some(&card)).await;
    let route = route_of(shared, key);
    finish(&base.handle, key, &added, None, route).await
}

/// Keeps the contact the library just added under `key`, with the card it
/// issued itself, and confirms its senders; the caller holds the gate. The
/// account the library proved must be the one asked for.
async fn hold(
    shared: &SharedState,
    base: &Base,
    key: AccountKey,
    added: &AddedContact,
    card: Option<&ContactCard>,
) -> Result<(), AddFault> {
    let account = added.account_id();
    if key_of(&account) != key {
        return Err(AddFault::RecordsDidNotCheck);
    }
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.accounts.hold(key, account);
        // An add can store another username: the list is asked for it again.
        session.usernames.remove(&key);
        if let Some(card) = card {
            session.cards.insert(key, card.clone());
        }
    }
    let outcome = confirm_held(&base.handle, key, card).await;
    record_confirm(shared, key, outcome);
    if outcome == Confirm::OtherAccount {
        return Err(AddFault::RecordsDidNotCheck);
    }
    Ok(())
}

/// The answer of an add: the row of the contact with the name the list shows
/// for it (the name of the user first, else the name it signed or the username
/// it was added by), the trust the library stores now, the safety number, and
/// how many messages of a request of the person the add deleted.
async fn finish(
    handle: &Handle,
    key: AccountKey,
    added: &AddedContact,
    username: Option<ContactName>,
    route: Route,
) -> Result<Added, AddFault> {
    let account = added.account_id();
    let number =
        SafetyNumber::from_digits(added.safety_number().digits()).ok_or(AddFault::Unclassified)?;
    let trust = handle
        .contact_trust(&account)
        .await
        .map_or_else(|_| trust_read(added.trust()), trust_read);
    let hex = lowercase_hex(account.as_bytes());
    // The library stores the username of an add by username; after any other
    // add the stored one is read.
    let added_by = async || match &username {
        Some(username) => Some(username.clone()),
        None => stored_username(handle, &account).await.ok().flatten(),
    };
    let known = name_of(handle, &account, added_by, &hex).await;
    // A contact held already may carry a name of the user's own: the card
    // shows the name the list shows.
    let local = handle.contact_local_name(&account).await.ok().flatten();
    let (name, chosen) = names_of(local.as_ref().map(LocalContactName::as_str), known);
    Ok(Added {
        contact: ContactLine {
            account: key,
            name,
            hex: AccountHex::new(hex),
            trust,
            route,
            chosen,
        },
        username,
        number,
        removed: added.request_texts_deleted(),
    })
}

#[cfg(test)]
pub(super) mod tests;
