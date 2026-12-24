// SPDX-License-Identifier: AGPL-3.0-only
//! The names that are compared, for the marks and warnings of names that look
//! equal (ADR 0028 section 2.9).
//!
//! - The account library makes the texts of a name ([`NameKey`]), and this is
//!   the one place that asks for them. The model compares them.
//! - The names of all contacts are read once, after the signal of their changes
//!   was taken, so no change falls between the two. After that one contact is
//!   read for one change, and all of them seldom ([`all_are_due`]).
//! - The numbers handed to the library are those of the contacts and the own
//!   one, never of a message request or of an account a search found: a
//!   stranger changes no text of a contact. When they change, every text is
//!   made again.
//! - A read that fails takes no name away: those of the read before stay, and
//!   the names are not whole. When it was the read of all contacts, it is tried
//!   again with no change needed ([`Names::next_try`]).
//! - Every name is kept as its row shows it, by the same functions. The texts
//!   stay in memory and end with the session.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use pigeon_sdk::linking_code::CheckCode;
use pigeon_sdk::{AccountId, ContactNameChange, ContactNameChanges, ContactRow, Handle, NameKey};
use tokio::time::error::Elapsed;
use tokio::time::{Instant, timeout_at};

use super::account::Account;
use super::calls::{reserved, stored};
use super::list::{Listed, contact_row, names_shown};
use super::reserved::Reserved;
use super::session::{SharedState, key_of};
use super::stored::own_person;
use crate::port::chat::{
    AccountKey, ChatEvent, ContactName, KnownNames, Me, NameTexts, NamedAccount,
};
use crate::port::first_run::AccountNumber;

/// How long after a read of all contacts no change starts another one. With a
/// thousand contacts the read takes the library thread some seconds, and every
/// other call waits for it.
const ALL_REST: Duration = Duration::from_secs(60);

/// Whether a change of one contact is followed by a read of all contacts: only
/// while the names are not `whole`, and when the last such read ended
/// [`ALL_REST`] ago or never did. `since_last` is that time.
fn all_are_due(whole: bool, since_last: Option<Duration>) -> bool {
    !whole && since_last.is_none_or(|since| since >= ALL_REST)
}

/// One account with the names that are compared, and their texts once made.
struct Entry {
    account: AccountKey,
    number: CheckCode,
    /// The name its row shows.
    shown: ContactName,
    /// The name a contact chose, when `shown` is its alias.
    chosen: Option<ContactName>,
    /// The texts of both, made with the numbers of now.
    texts: Option<(NameTexts, Option<NameTexts>)>,
}

impl Entry {
    fn new(account: AccountKey, number: CheckCode, shown: ContactName) -> Self {
        Self {
            account,
            number,
            shown,
            chosen: None,
            texts: None,
        }
    }

    /// The entry of the contact `row`, named as the contact list names it.
    fn of_contact(row: &ContactRow, reserved: &Reserved) -> Self {
        let (shown, chosen) = names_shown(row, reserved);
        Self {
            chosen,
            ..Self::new(key_of(&row.account_id()), row.account_number(), shown)
        }
    }

    /// The entry as the port gives it. Its texts are made if they are not.
    fn told(&mut self, numbers: &[CheckCode]) -> NamedAccount {
        let (texts, chosen) = self.texts.get_or_insert_with(|| {
            let chosen = self.chosen.as_ref().map(|chosen| texts_of(chosen, numbers));
            (texts_of(&self.shown, numbers), chosen)
        });
        NamedAccount {
            account: self.account,
            number: AccountNumber::new(self.number.to_display_text()),
            shown: self.shown.clone(),
            texts: texts.clone(),
            chosen: chosen.clone(),
        }
    }
}

/// The texts of `name`, compared among accounts with the numbers `numbers`.
fn texts_of(name: &ContactName, numbers: &[CheckCode]) -> NameTexts {
    let key = NameKey::of(name.text(), numbers);
    NameTexts::new(key.for_mark(), key.for_warning())
}

/// The names of a session.
#[derive(Default)]
pub(super) struct Names {
    /// The contacts, by account.
    contacts: BTreeMap<AccountKey, Entry>,
    /// Whether the last read of all contacts gave every one, and each read of
    /// one contact since then gave it.
    whole: bool,
    /// When the last read of all contacts ended.
    all_read: Option<Instant>,
    /// That read gave no contact at all, but an error.
    all_failed: bool,
    /// The number of the own account, once the runtime was told it.
    own_number: Option<CheckCode>,
    /// How many times the numbers changed.
    changed: u64,
    /// The own account, when it has a name.
    own: Option<Entry>,
    /// The message requests read last whose sender has a name.
    requests: Vec<Entry>,
    /// The accounts the last search found.
    found: Vec<Entry>,
    /// What the UI was told last; `None` before it asked.
    told: Option<Arc<KnownNames>>,
    /// The changes are followed.
    followed: bool,
}

impl Names {
    /// The own account is `own`: its number is one of the numbers.
    pub(super) fn own_account(&mut self, own: &AccountId) {
        self.own_number = Some(CheckCode::of(own));
        self.numbers_changed();
    }

    /// The numbers that every text is made with.
    fn numbers(&self) -> Vec<CheckCode> {
        let contacts = self.contacts.values().map(|entry| entry.number.clone());
        contacts.chain(self.own_number.clone()).collect()
    }

    /// The numbers changed: no text made before can be compared any more.
    fn numbers_changed(&mut self) {
        self.changed = self.changed.saturating_add(1);
        let contacts = self.contacts.values_mut().chain(&mut self.own);
        for entry in contacts.chain(&mut self.requests).chain(&mut self.found) {
            entry.texts = None;
        }
    }

    /// The names of all contacts, as they were just read; `whole` when none was
    /// left out.
    fn every_contact(&mut self, contacts: Vec<Entry>, whole: bool) {
        let before = self.numbers();
        self.contacts = contacts
            .into_iter()
            .map(|entry| (entry.account, entry))
            .collect();
        self.whole = whole;
        self.all_failed = false;
        if self.numbers() != before {
            self.numbers_changed();
        }
    }

    /// The contacts, or one of them, could not be read. The names of the read
    /// before are still compared.
    fn not_read(&mut self) {
        self.whole = false;
    }

    /// The read of all contacts failed.
    fn every_failed(&mut self) {
        self.not_read();
        self.all_failed = true;
    }

    /// When all contacts are read again with no change of any: [`ALL_REST`]
    /// after a read of them that failed. One contact that cannot be read starts
    /// none, or a damaged record would cost that read every minute.
    fn next_try(&self) -> Option<Instant> {
        self.all_read
            .filter(|_| self.all_failed)
            .map(|end| end + ALL_REST)
    }

    /// The contact `account` was read again.
    fn read_again(&mut self, account: AccountKey, read: Listed<Entry>) {
        match read {
            Listed::Row(entry) => self.one_contact(entry),
            Listed::No => self.no_contact(account),
            Listed::NotKnown => self.not_read(),
        }
    }

    /// One contact, as it was just read. Only a new one changes the numbers.
    fn one_contact(&mut self, entry: Entry) {
        if self.contacts.insert(entry.account, entry).is_none() {
            self.numbers_changed();
        }
    }

    /// The account `account` is no contact.
    fn no_contact(&mut self, account: AccountKey) {
        if self.contacts.remove(&account).is_some() {
            self.numbers_changed();
        }
    }

    /// The own person `me`: the display name, else the username.
    fn own_is(&mut self, me: &Me) {
        let username = || {
            let held = me.username.as_ref()?;
            Some(ContactName::chosen(held.name.clone()))
        };
        self.own = self.own_number.clone().and_then(|number| {
            let name = me.name.clone().or_else(username)?;
            Some(Entry::new(me.account, number, name))
        });
    }

    /// The names as they are now, when they are not what the UI was told last.
    fn news(&mut self) -> Option<Arc<KnownNames>> {
        let numbers = self.numbers();
        let every = |entries: &mut [Entry]| -> Vec<NamedAccount> {
            entries.iter_mut().map(|one| one.told(&numbers)).collect()
        };
        let (requests, found) = (every(&mut self.requests), every(&mut self.found));
        let last = self.told.as_ref().map_or(0, |told| told.version);
        let now = KnownNames {
            version: last,
            whole: self.whole,
            numbers: self.changed,
            contacts: self
                .contacts
                .values_mut()
                .map(|one| one.told(&numbers))
                .collect(),
            own: self.own.as_mut().map(|own| own.told(&numbers)),
            requests,
            found,
        };
        if self.told.as_deref() == Some(&now) {
            return None;
        }
        let now = Arc::new(KnownNames {
            version: last.saturating_add(1),
            ..now
        });
        self.told = Some(Arc::clone(&now));
        Some(now)
    }
}

/// Runs `change` on the names of the session, and tells the UI what came of it
/// once it asked for the names.
fn change<A: Account>(shared: &SharedState<A>, change: impl FnOnce(&mut Names)) {
    let mut state = shared.borrow_mut();
    let Some(session) = state.session.as_mut() else {
        return;
    };
    change(&mut session.names);
    if session.names.told.is_none() {
        return;
    }
    if let Some(news) = session.names.news() {
        state.emit(ChatEvent::NamesChanged(news));
    }
}

/// The own person was read.
pub(super) fn own_is<A: Account>(shared: &SharedState<A>, me: &Me) {
    change(shared, |names| names.own_is(me));
}

/// The message requests were read: the account and the name of each whose sender
/// has one.
pub(super) fn requests_are<A: Account>(
    shared: &SharedState<A>,
    requests: impl Iterator<Item = (AccountId, Option<ContactName>)>,
) {
    let named = requests.filter_map(|(account, name)| {
        Some(Entry::new(key_of(&account), CheckCode::of(&account), name?))
    });
    change(shared, |names| names.requests = named.collect());
}

/// A search found these accounts.
pub(super) fn found_are<A: Account>(
    shared: &SharedState<A>,
    found: impl Iterator<Item = (AccountKey, CheckCode, ContactName)>,
) {
    let named = found.map(|(account, number, name)| Entry::new(account, number, name));
    change(shared, |names| names.found = named.collect());
}

/// The port call `known_names`: the first one of a session reads all contacts. A
/// later one gives what is known, which [`follow`] keeps up to date.
pub(super) async fn known_names(shared: &SharedState) -> Arc<KnownNames> {
    let Some(handle) = stored(shared) else {
        return Arc::default();
    };
    let changes = take_changes(shared, &handle).await;
    if let Some(changes) = changes {
        // It is kept in the names as it is read.
        let _ = own_person(shared).await;
        read_every(shared, &handle).await;
        let follow = follow(Rc::clone(shared), handle, changes);
        let task = tokio::task::spawn_local(follow);
        shared.borrow_mut().track(task);
    }
    let mut state = shared.borrow_mut();
    let Some(session) = state.session.as_mut() else {
        return Arc::default();
    };
    let news = session.names.news();
    news.or_else(|| session.names.told.clone())
        .unwrap_or_default()
}

/// The changes of the names from now on, for the first caller of a session. The
/// first answer, which asks for every name, is taken: the caller reads them.
async fn take_changes(shared: &SharedState, handle: &Handle) -> Option<ContactNameChanges> {
    {
        let mut state = shared.borrow_mut();
        let names = &mut state.session.as_mut()?.names;
        if std::mem::replace(&mut names.followed, true) {
            return None;
        }
    }
    let mut changes = handle.contact_name_changes();
    let _ = changes.next().await;
    Some(changes)
}

/// Whether the next change is followed by a read of all contacts
/// ([`all_are_due`]).
fn all_follow(shared: &SharedState) -> bool {
    let state = shared.borrow();
    state.session.as_ref().is_some_and(|session| {
        let names = &session.names;
        all_are_due(names.whole, names.all_read.map(|end| end.elapsed()))
    })
}

/// Reads the names of all contacts.
async fn read_every(shared: &SharedState, handle: &Handle) {
    let Some(reserved) = reserved(shared) else {
        return;
    };
    match handle.contact_names().await {
        Ok(read) => {
            let contacts = read
                .rows()
                .iter()
                .map(|row| Entry::of_contact(row, &reserved))
                .collect();
            let whole = read.unreadable() == 0;
            change(shared, |names| names.every_contact(contacts, whole));
        }
        Err(_) => change(shared, Names::every_failed),
    }
    change(shared, |names| names.all_read = Some(Instant::now()));
}

/// What `change` gives, or an error when `at` comes first.
async fn before<T>(at: Option<Instant>, change: impl Future<Output = T>) -> Result<T, Elapsed> {
    match at {
        Some(at) => timeout_at(at, change).await,
        None => Ok(change.await),
    }
}

/// When a read of all contacts that failed is tried again.
fn next_try(shared: &SharedState) -> Option<Instant> {
    let state = shared.borrow();
    state.session.as_ref()?.names.next_try()
}

/// Reads again what each of `changes` names, and all contacts when a read of
/// them failed, until the account is closed.
async fn follow(shared: SharedState, handle: Handle, mut changes: ContactNameChanges) {
    let Some(reserved) = reserved(&shared) else {
        return;
    };
    loop {
        let Ok(told) = before(next_try(&shared), changes.next()).await else {
            read_every(&shared, &handle).await;
            continue;
        };
        match told {
            None => return,
            Some(ContactNameChange::Of(account)) => {
                let all = all_follow(&shared);
                let read = match contact_row(&handle, &account).await {
                    Listed::Row(row) => Listed::Row(Entry::of_contact(&row, &reserved)),
                    Listed::No => Listed::No,
                    Listed::NotKnown => Listed::NotKnown,
                };
                change(&shared, |names| names.read_again(key_of(&account), read));
                if all {
                    read_every(&shared, &handle).await;
                }
            }
            Some(ContactNameChange::Every) => read_every(&shared, &handle).await,
        }
    }
}

#[cfg(test)]
mod tests;
