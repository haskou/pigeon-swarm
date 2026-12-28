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
//! The answer of an add waits for the add of the library only ([`run`]). The
//! confirm and the fetch of the profile ask the nodes of the card again, and a
//! node of a contact can be silent: they come after the answer, and the UI is
//! told to read the list again when they ended.
//!
//! The library accepts the account before it derives the safety number and reads
//! the trust, so an add that failed there can have stored the contact. Then that
//! one contact is read before anything is said.
//!
//! An add that the library refuses because the keys of the account changed can go
//! on after its number was compared. The library says which account it holds for
//! the bytes of the card or of the entry; that account is kept until the add flow
//! moves on, and its number is asked for in [`super::trust`]. When the library
//! names none there is nothing to compare here.
//!
//! The card is dropped with the add: the library keeps the nodes of it that
//! answered, and makes the target of the confirm and of the fetch from the
//! stored contact, however it was added. When a card changed the nodes of a
//! contact that the person had already, or an add by username removed them, the
//! answer says so.

use std::rc::Rc;

use pigeon_sdk::messenger::AddedContact;
use pigeon_sdk::profile::username::{AccountHandle, HandleLookup, LookedUp};
use pigeon_sdk::{
    AccountId, ContactCard, Handle, HandleError, LocalContactName, NetworkId, NodeRoles,
    lowercase_hex,
};

use super::super::connector;
use super::account::Account;
use super::alike;
use super::calls::{
    Confirm, base, confirm_held, confirm_senders, fetch_once, fetch_profile, name_of, names_of,
    record_confirm, reserved, roles_of,
};
use super::list::{Listed, held_account, is_contact, stored_facts, stored_line, stored_username};
use super::mapping::{
    add_card_fault, add_fault, card_fault, find_fault, may_be_kept, nodes_changed, paste_fault,
    trust_read,
};
use super::reserved::Reserved;
use super::session::{ChatSession, SharedState, key_of, number_of};
use super::thread::Answer;
use crate::port::chat::{
    AccountHex, AccountKey, AddAnswer, AddFault, Added, CardFault, CardFound, CardText, ChatEvent,
    ContactLine, ContactName, FindFault, Found, NodesChange, PasteFault, PastedCard, SafetyNumber,
    SearchText,
};
use crate::port::first_run::AccountNumber;

/// The port call `own_card`.
pub(super) async fn own_card(shared: &SharedState) -> Result<CardText, CardFault> {
    let (handle, node) = base(shared).ok_or(CardFault::NotOpen)?;
    let roles = roles_of(&node).ok_or(CardFault::Unclassified)?;
    let card = handle
        .contact_card(&NetworkId::public(), &roles)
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
    leave(shared);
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
    let reserved = reserved(shared).ok_or(FindFault::Closed)?;
    let found: Vec<Found> = entries
        .iter()
        .map(|entry| found_of(entry, &reserved))
        .collect();
    let numbers = entries.iter().map(AccountHandle::account_number);
    let named = found.iter().zip(numbers);
    alike::found_are(
        shared,
        named.map(|(found, number)| (found.account, number, found.username.clone())),
    );
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.last_search = entries;
    }
    Ok(found)
}

/// The line of a search for `entry`.
fn found_of(entry: &AccountHandle, reserved: &Reserved) -> Found {
    Found {
        account: AccountKey::new(entry.account_id),
        username: reserved.chosen(entry.name.as_str(), &entry.account_number()),
        number: AccountNumber::new(entry.account_number().to_display_text()),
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
    leave(shared);
    let card = card_of_text(pasted.as_text())?;
    let account = *card.account_bytes();
    let number = AccountNumber::new(card.account_number().to_display_text());
    let mut state = shared.borrow_mut();
    let session = state.session.as_mut().ok_or(PasteFault::Closed)?;
    session.last_card = Some(card);
    Ok(CardFound {
        account: AccountKey::new(account),
        number,
    })
}

/// The port call `leave_add`, and the start of every search, read of a card and
/// add: the account of a refused add is kept no longer.
pub(super) fn leave<A: Account>(shared: &SharedState<A>) {
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.refused_add = None;
    }
}

/// Who an add takes: what the person chose, as the account library gave it.
enum Source {
    /// An account of the last search, with the roles of the own node.
    Found(AccountHandle, NodeRoles),
    /// The card read last.
    Card(ContactCard),
}

impl Source {
    /// The bytes of the account that the card or the entry gives.
    const fn claim(&self) -> &[u8; 32] {
        match self {
            Self::Found(entry, _) => &entry.account_id,
            Self::Card(card) => card.account_bytes(),
        }
    }
}

/// One add of the account `key`, with the calls of the library it makes.
struct OneAdd {
    shared: SharedState,
    handle: Handle,
    key: AccountKey,
    source: Source,
}

/// The add of the account `key`, of what `pick` takes out of the session with
/// the roles of its node.
fn add_of(
    shared: &SharedState,
    key: AccountKey,
    pick: impl FnOnce(&ChatSession, NodeRoles) -> Option<Source>,
) -> Result<OneAdd, AddFault> {
    leave(shared);
    let state = shared.borrow();
    let session = state.session.as_ref().ok_or(AddFault::Closed)?;
    let roles = session
        .node
        .as_deref()
        .and_then(roles_of)
        .ok_or(AddFault::Unclassified)?;
    let source = pick(session, roles).ok_or(AddFault::Gone)?;
    Ok(OneAdd {
        shared: Rc::clone(shared),
        handle: session.handle.clone(),
        key,
        source,
    })
}

/// The port call `add_found`: the account `key` of the last search.
pub(super) async fn add_found(
    shared: &SharedState,
    key: AccountKey,
    answer: Answer<Result<AddAnswer, AddFault>>,
) {
    let add = add_of(shared, key, |session, roles| {
        session
            .last_search
            .iter()
            .find(|entry| AccountKey::new(entry.account_id) == key)
            .map(|entry| Source::Found(entry.clone(), roles))
    });
    match add {
        Ok(add) => run(shared, key, &add, answer).await,
        Err(fault) => answer.send(Err(fault)),
    }
}

/// The port call `add_card`: the account `key` of the last card read.
pub(super) async fn add_card(
    shared: &SharedState,
    key: AccountKey,
    answer: Answer<Result<AddAnswer, AddFault>>,
) {
    let add = add_of(shared, key, |session, _| {
        session
            .last_card
            .clone()
            .filter(|card| AccountKey::new(*card.account_bytes()) == key)
            .map(Source::Card)
    });
    match add {
        Ok(add) => run(shared, key, &add, answer).await,
        Err(fault) => answer.send(Err(fault)),
    }
}

/// Why the library did not end an add.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddFailed {
    /// The contact was not stored.
    NotStored(AddFault),
    /// The contact can be stored all the same: the list says it.
    MayBeKept(AddFault),
}

impl AddFailed {
    /// The failure `error` of the library, which the app tells as `fault`.
    const fn of(error: &HandleError, fault: AddFault) -> Self {
        if may_be_kept(error) {
            Self::MayBeKept(fault)
        } else {
            Self::NotStored(fault)
        }
    }
}

/// The calls of the library that one add makes. [`run`] gives their order.
trait AddCalls {
    /// What the library says of the contact it stored.
    type Stored;

    /// The library asks the node for the records of the account and stores the
    /// contact; the session holds it then.
    async fn store(&self) -> Result<Self::Stored, AddFailed>;

    /// The answer of the add, read from the store alone.
    async fn read(&self, stored: &Self::Stored) -> Result<Added, AddFault>;

    /// The contact as the store has it, after the library failed or its
    /// answer could not be read.
    async fn look(&self) -> Listed<ContactLine>;

    /// The confirm of the senders of the contact, at its nodes.
    async fn confirm(&self) -> Confirm;

    /// The fetch of the profile of the contact, at its nodes.
    async fn fetch_name(&self);
}

/// Runs the add `calls` of the account `key` and sends its `answer` as soon as
/// the library stored the contact: no later request to a node holds it up.
///
/// The confirm of the senders follows under the same hold of the gate of the
/// inbox loop, so no read of the inbox comes between the two. What it finds is
/// recorded as the confirm on the tick records it: a failed one is tried again
/// there. The profile is fetched last, and then the UI reads the list again.
///
/// When the library failed and can have stored the contact, the contact is read
/// first: one that is there was added, and one that is not was not. A contact
/// the library did store is confirmed whatever its answer and that read say, and
/// no answer says that it was not added.
async fn run<A: Account, C: AddCalls>(
    shared: &SharedState<A>,
    key: AccountKey,
    calls: &C,
    answer: Answer<Result<AddAnswer, AddFault>>,
) {
    let gate = match shared.borrow().session.as_ref() {
        Some(session) => Rc::clone(&session.loop_gate),
        None => return answer.send(Err(AddFault::Closed)),
    };
    let held = gate.lock().await;
    let done = match calls.store().await {
        Ok(stored) => match calls.read(&stored).await {
            Ok(added) => Ok(AddAnswer::Added(added)),
            Err(_) => match calls.look().await {
                Listed::Row(line) => Ok(AddAnswer::Kept(line)),
                Listed::No | Listed::NotKnown => Err(AddFault::NotKnown),
            },
        },
        Err(AddFailed::NotStored(fault)) => return answer.send(Err(fault)),
        Err(AddFailed::MayBeKept(fault)) => match calls.look().await {
            Listed::Row(line) => Ok(AddAnswer::Kept(line)),
            Listed::No => return answer.send(Err(fault)),
            Listed::NotKnown => return answer.send(Err(AddFault::NotKnown)),
        },
    };
    answer.send(done);
    let outcome = calls.confirm().await;
    record_confirm(shared, key, outcome);
    drop(held);
    // Another account was told with the record, and its profile is not asked for.
    if outcome != Confirm::OtherAccount {
        calls.fetch_name().await;
        shared.borrow().emit(ChatEvent::ContactsChanged);
    }
}

/// A contact the library stored.
struct StoredContact {
    /// What the library says of it.
    added: AddedContact,
    /// What the add changed of the nodes of the contact.
    nodes_changed: NodesChange,
}

/// The account to compare after an add of `key` was refused for changed keys:
/// `held`, what the library says of the bytes of the card or of the entry. An
/// error, no account and another account than the one asked for are all none.
fn to_compare<E>(key: AccountKey, held: Result<Option<AccountId>, E>) -> Option<AccountId> {
    held.ok().flatten().filter(|account| key_of(account) == key)
}

impl OneAdd {
    /// Why this add was refused for changed keys: the number can be compared here
    /// when the library names the account, which the session keeps for that.
    async fn refused_for_keys(&self) -> AddFault {
        let held = held_account(&self.handle, self.source.claim()).await;
        let mut state = self.shared.borrow_mut();
        let Some(session) = state.session.as_mut() else {
            return AddFault::Closed;
        };
        session.refused_add = to_compare(self.key, held);
        match session.refused_add {
            Some(_) => AddFault::KeysToCompare,
            None => AddFault::KeysChanged,
        }
    }

    /// The add at the library. The account it proved must be the one asked for.
    async fn add(&self) -> Result<StoredContact, AddFailed> {
        let (added, nodes_changed) = match &self.source {
            Source::Found(entry, roles) => {
                let added = self
                    .handle
                    .add_contact_from_entry(&NetworkId::public(), entry, roles)
                    .await;
                let added = added.map_err(|error| AddFailed::of(&error, add_fault(&error)))?;
                // This add stores no node: it can only remove the ones of a card,
                // and only a contact the person had has some.
                let nodes_changed = nodes_changed(added.kept_nodes(), true);
                (added, nodes_changed)
            }
            Source::Card(card) => {
                // Asked before the add, which makes it a contact. When the account
                // cannot be read, a change of the nodes is told.
                let had = is_contact(&self.shared, &self.handle, self.key).await;
                let added = self.handle.add_contact(&NetworkId::public(), card).await;
                let added = added.map_err(|error| AddFailed::of(&error, add_card_fault(&error)))?;
                let nodes_changed = nodes_changed(added.kept_nodes(), had);
                (added, nodes_changed)
            }
        };
        let account = added.account_id();
        if key_of(&account) != self.key {
            return Err(AddFailed::NotStored(AddFault::RecordsDidNotCheck));
        }
        if let Some(session) = self.shared.borrow_mut().session.as_mut() {
            session.added(self.key, account);
        }
        Ok(StoredContact {
            added,
            nodes_changed,
        })
    }
}

impl AddCalls for OneAdd {
    type Stored = StoredContact;

    async fn store(&self) -> Result<StoredContact, AddFailed> {
        match self.add().await {
            Err(AddFailed::NotStored(AddFault::KeysChanged)) => {
                Err(AddFailed::NotStored(self.refused_for_keys().await))
            }
            done => done,
        }
    }

    async fn read(&self, stored: &StoredContact) -> Result<Added, AddFault> {
        let reserved = reserved(&self.shared).ok_or(AddFault::Unclassified)?;
        let username = match &self.source {
            Source::Found(entry, _) => {
                Some(reserved.chosen(entry.name.as_str(), &entry.account_number()))
            }
            Source::Card(_) => None,
        };
        finish(&self.handle, &reserved, self.key, stored, username).await
    }

    async fn look(&self) -> Listed<ContactLine> {
        stored_line(&self.shared, &self.handle, self.key).await
    }

    async fn confirm(&self) -> Confirm {
        confirm_held(&self.shared, self.key, async |contact| {
            confirm_senders(&self.handle, contact).await
        })
        .await
    }

    async fn fetch_name(&self) {
        fetch_once(&self.shared, self.key, async |contact| {
            fetch_profile(&self.handle, contact).await;
        })
        .await;
    }
}

/// The answer of an add: the row of the contact with the name the list shows
/// for it (the name of the user first, else the name it signed or the username
/// it was added by), the trust the library stores now, the safety number, how
/// many messages of a request of the person the add deleted, and what the add
/// changed of the nodes of the contact.
async fn finish(
    handle: &Handle,
    reserved: &Reserved,
    key: AccountKey,
    stored: &StoredContact,
    username: Option<ContactName>,
) -> Result<Added, AddFault> {
    let added = &stored.added;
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
        None => stored_username(handle, reserved, &account)
            .await
            .ok()
            .flatten(),
    };
    let known = name_of(handle, reserved, &account, added_by).await;
    // A contact held already may carry a name of the user's own: the card
    // shows the name the list shows.
    let local = handle.contact_local_name(&account).await.ok().flatten();
    let (name, chosen) = names_of(local.as_ref().map(LocalContactName::as_str), known);
    Ok(Added {
        contact: ContactLine {
            account: key,
            name,
            hex: AccountHex::new(hex),
            number: number_of(&account),
            trust,
            facts: stored_facts(handle, &account).await,
            chosen,
        },
        username,
        number,
        removed: added.request_texts_deleted(),
        nodes_changed: stored.nodes_changed,
    })
}

#[cfg(test)]
pub(super) mod tests;
