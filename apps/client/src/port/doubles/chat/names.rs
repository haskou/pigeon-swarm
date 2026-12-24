// SPDX-License-Identifier: AGPL-3.0-only
//! The compared names of the doubles. The texts of a name are its own letters,
//! in lower case and cut as the account library cuts them: which names look
//! equal is the rule of the library and is tested there.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::port::chat::{
    AccountKey, ContactLine, ContactName, KnownNames, NameTexts, NamedAccount,
};
use crate::port::first_run::AccountNumber;

/// The texts of the name `name`.
fn texts(name: &ContactName) -> NameTexts {
    let cut = |length| -> String { name.text().to_lowercase().chars().take(length).collect() };
    NameTexts::new(&[cut(8)], &[cut(16)])
}

/// The account `account` with the number `number`, shown as `name`.
pub(crate) fn named(
    account: AccountKey,
    number: &AccountNumber,
    name: &ContactName,
) -> NamedAccount {
    NamedAccount {
        account,
        number: number.clone(),
        shown: name.clone(),
        texts: texts(name),
        chosen: None,
    }
}

/// The names of the contacts `rows`, each account once, and every one read.
pub(crate) fn names_of<'a>(rows: impl IntoIterator<Item = &'a ContactLine>) -> Arc<KnownNames> {
    let contacts: BTreeMap<AccountKey, NamedAccount> = rows
        .into_iter()
        .map(|row| {
            let named = NamedAccount {
                chosen: row.chosen.as_ref().map(texts),
                ..named(row.account, &row.number, &row.name)
            };
            (row.account, named)
        })
        .collect();
    Arc::new(KnownNames {
        version: 1,
        whole: true,
        contacts: contacts.into_values().collect(),
        ..KnownNames::default()
    })
}
