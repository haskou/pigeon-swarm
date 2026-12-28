// SPDX-License-Identifier: AGPL-3.0-only
//! Which accounts are shown by names that look equal, and what a screen says of
//! it. The names of accounts are compared with each other here. Whether a name
//! reads like the name of the app or like a reserved name is asked in the backend
//! (`backend::chat::reserved`).
//!
//! - Two names look equal when they share a text of the account library
//!   ([`NameTexts`]): a short one for the mark, a long one for a warning.
//! - Only a contact causes a warning: a stranger who takes the name of a contact,
//!   or the own name, gives a mark and nothing more.
//! - A contact with an equal name that is known causes a warning also while the
//!   names of all contacts are not known: one contact that cannot be read takes
//!   none away. No text says that a name is the only one.

use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::Arc;

use super::{AddPhase, RequestsPane, Shell};
use crate::port::chat::{
    AccountKey, ContactLine, ContactName, KnownNames, NameTexts, NamedAccount,
};
use crate::port::first_run::AccountNumber;

/// The symbols of a group of an account number.
const GROUP: usize = 4;

/// The groups of a whole account number.
const GROUPS: usize = 4;

/// The fewest groups of a mark while the names are not known: nobody can say
/// then from which number it has to differ.
const GROUPS_NOT_KNOWN: usize = 2;

/// The start of an account number, as a mark shows it: whole groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortNumber {
    text: String,
    whole: bool,
}

impl ShortNumber {
    /// The first `groups` groups of `number`, one at least.
    fn of(number: &AccountNumber, groups: usize) -> Self {
        let every: Vec<&str> = number.text().split(' ').collect();
        let shown = groups.clamp(1, every.len().max(1));
        Self {
            text: every
                .iter()
                .take(shown)
                .copied()
                .collect::<Vec<_>>()
                .join(" "),
            whole: shown >= every.len(),
        }
    }

    /// The groups, parted by a space.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether it is the whole number: any other one is drawn as a start.
    #[must_use]
    pub const fn is_whole(&self) -> bool {
        self.whole
    }
}

/// What an account is whose name is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    /// A contact.
    Contact,
    /// The contact that was just added.
    JustAdded,
    /// The sender of a message request.
    Request,
    /// An account that a search found.
    Found,
}

/// The names as they were read, and what follows from them.
#[derive(Debug, PartialEq, Eq)]
struct Compared {
    known: Arc<KnownNames>,
    /// The place of each contact in the list of `known`.
    places: HashMap<AccountKey, usize>,
    /// How many groups the mark of a contact has. A contact with no equal name
    /// is not here.
    groups: HashMap<AccountKey, usize>,
    /// The contacts shown by a name with this long text.
    shown: HashMap<String, Vec<AccountKey>>,
    /// The contacts with an alias that chose a name with this long text.
    chosen: HashMap<String, Vec<AccountKey>>,
}

/// The names the shell compares. Before the first read none is known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names(Option<Rc<Compared>>);

impl Names {
    /// No name was read yet.
    #[must_use]
    pub const fn unread() -> Self {
        Self(None)
    }

    /// The names `known`.
    #[must_use]
    pub fn of(known: Arc<KnownNames>) -> Self {
        let places = known.contacts.iter().enumerate();
        let places = places
            .map(|(place, named)| (named.account, place))
            .collect();
        let mut chosen = HashMap::new();
        let mut shown = HashMap::new();
        for named in &known.contacts {
            index(&mut shown, named.account, &named.texts);
            if let Some(texts) = &named.chosen {
                index(&mut chosen, named.account, texts);
            }
        }
        Self(Some(Rc::new(Compared {
            groups: groups_of(&known, &places),
            places,
            shown,
            chosen,
            known,
        })))
    }

    /// These names, or `known` when it is newer.
    #[must_use]
    pub fn or_newer(self, known: Arc<KnownNames>) -> Self {
        match &self.0 {
            Some(held) if held.known.version >= known.version => self,
            Some(_) | None => Self::of(known),
        }
    }

    /// The mark of the row `row` of a contact, in the list and in the head of a
    /// chat: long enough to tell its number from the one of every account with an
    /// equal name; `None` when there is none. While the names of all contacts are
    /// not known, or the row shows another name than the known one, every such row
    /// has a mark.
    #[must_use]
    pub fn mark(&self, row: &ContactLine) -> Option<ShortNumber> {
        let groups = self
            .0
            .as_ref()
            .and_then(|held| held.groups.get(&row.account).copied());
        let groups = if self.knows(row) {
            groups?
        } else {
            groups.unwrap_or_default().max(GROUPS_NOT_KNOWN)
        };
        Some(ShortNumber::of(&row.number, groups))
    }

    /// Whether every name was read, the one that `row` shows among them.
    fn knows(&self, row: &ContactLine) -> bool {
        let whole = self.0.as_deref().filter(|held| held.known.whole);
        whole
            .and_then(|held| held.contact(row.account))
            .is_some_and(|named| named.shown.is_the_name(&row.name))
    }

    /// Whether another contact has a name that looks equal to `name`, which
    /// `account` is shown by.
    #[must_use]
    pub fn warns(&self, whose: Whose, account: AccountKey, name: &ContactName) -> bool {
        self.texts(whose, account, name)
            .is_some_and(|texts| !self.contacts_like(whose, account, texts).is_empty())
    }

    /// The texts of `name`, when `account` is known by it.
    pub(super) fn texts(
        &self,
        whose: Whose,
        account: AccountKey,
        name: &ContactName,
    ) -> Option<&NameTexts> {
        let held = self.0.as_deref()?;
        let named = match whose {
            Whose::Contact | Whose::JustAdded => held.contact(account),
            Whose::Request => of_account(&held.known.requests, account),
            Whose::Found => of_account(&held.known.found, account),
        };
        named
            .filter(|named| named.shown.is_the_name(name))
            .map(|named| &named.texts)
    }

    /// Which account numbers the texts were made with: only texts of one count
    /// can be compared. `None` while no name was read.
    pub(super) fn numbers(&self) -> Option<u64> {
        self.0.as_ref().map(|held| held.known.numbers)
    }

    /// The other contacts with a name that looks equal over a longer part to one
    /// with the texts `texts`, which `account` is shown by, never `account` itself.
    /// They are those that were read: there may be more while the names are not whole.
    /// The name that a contact with an alias chose counts beside an account that is
    /// not shown by an alias yet, and is not on the screen of the contact.
    pub(super) fn contacts_like(
        &self,
        whose: Whose,
        account: AccountKey,
        texts: &NameTexts,
    ) -> BTreeSet<AccountKey> {
        let Some(held) = self.0.as_deref() else {
            return BTreeSet::new();
        };
        let chosen = match whose {
            Whose::Contact => None,
            Whose::JustAdded | Whose::Request | Whose::Found => Some(&held.chosen),
        };
        std::iter::once(&held.shown)
            .chain(chosen)
            .flat_map(|index| {
                let texts = texts.for_warning().iter();
                texts.filter_map(|text| index.get(text)).flatten().copied()
            })
            .filter(|other| *other != account)
            .collect()
    }
}

impl Shell {
    /// Whether a contact has a name like the one of the request chosen in `pane`.
    #[must_use]
    pub fn chosen_shares_a_name(&self, pane: &RequestsPane) -> bool {
        let line = pane.chosen.as_ref().map(|chosen| &chosen.line);
        line.is_some_and(|line| {
            let name = line.name.as_ref();
            name.is_some_and(|name| self.names.warns(Whose::Request, line.account, name))
        })
    }

    /// Whether another contact has a name like the one of the contact that was
    /// just added.
    #[must_use]
    pub fn added_shares_a_name(&self) -> bool {
        let Some(AddPhase::Added { added, .. }) = self.add.as_ref().map(|flow| &flow.phase) else {
            return false;
        };
        let contact = &added.contact;
        self.names
            .warns(Whose::JustAdded, contact.account, &contact.name)
    }
}

impl Compared {
    /// The contact `account`.
    fn contact(&self, account: AccountKey) -> Option<&NamedAccount> {
        self.known.contacts.get(*self.places.get(&account)?)
    }
}

/// The one of `every` that is `account`.
fn of_account(every: &[NamedAccount], account: AccountKey) -> Option<&NamedAccount> {
    every.iter().find(|named| named.account == account)
}

/// Puts `account` under each long text of `texts`.
fn index(index: &mut HashMap<String, Vec<AccountKey>>, account: AccountKey, texts: &NameTexts) {
    for text in texts.for_warning() {
        index.entry(text.clone()).or_default().push(account);
    }
}

/// How many groups the mark of each contact has that shares a short text with
/// another account: one that chose its name, a stranger or the own account
/// among them.
///
/// The accounts of one text are sorted by their numbers, so the longest start
/// that a number shares with any other is the one it shares with a neighbour.
fn groups_of(
    known: &KnownNames,
    contacts: &HashMap<AccountKey, usize>,
) -> HashMap<AccountKey, usize> {
    let others = known.requests.iter().chain(&known.own);
    let others = others.filter(|named| !contacts.contains_key(&named.account));
    let mut alike: HashMap<&str, Vec<(String, AccountKey)>> = HashMap::new();
    for named in known.contacts.iter().chain(others) {
        for text in named.texts.for_mark() {
            let one = (symbols_seen(&named.number), named.account);
            alike.entry(text).or_default().push(one);
        }
    }
    let mut groups = HashMap::new();
    for mut accounts in alike.into_values().filter(|accounts| accounts.len() > 1) {
        accounts.sort_unstable();
        for (place, (symbols, account)) in accounts.iter().enumerate() {
            if !contacts.contains_key(account) {
                continue;
            }
            let before = place.checked_sub(1).and_then(|place| accounts.get(place));
            let shared = before
                .into_iter()
                .chain(accounts.get(place + 1))
                .map(|(other, _)| shared_start(symbols, other))
                .max()
                .unwrap_or_default();
            let needed = (shared / GROUP + 1).min(GROUPS);
            let held = groups.entry(*account).or_insert(needed);
            *held = needed.max(*held);
        }
    }
    groups
}

/// The symbols of `number`, those that are read for one another as one.
fn symbols_seen(number: &AccountNumber) -> String {
    let symbols = number.text().chars();
    symbols
        .filter(|symbol| *symbol != ' ')
        .map(|symbol| match symbol {
            '5' => 'S',
            '8' => 'B',
            '2' => 'Z',
            other => other,
        })
        .collect()
}

/// How many symbols `one` and `other` have in common from their start.
fn shared_start(one: &str, other: &str) -> usize {
    let pairs = one.chars().zip(other.chars());
    pairs.take_while(|(one, other)| one == other).count()
}
