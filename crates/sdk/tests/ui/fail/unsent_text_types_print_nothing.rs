// SPDX-License-Identifier: AGPL-3.0-only
//! No type that holds an unsent text or names who has one is `Debug` or `Display`, so no log line
//! can print one.
use pigeon_sdk::{AccountsWithUnsent, StoredUnsentText, UnsentTextList};

fn probe(text: &StoredUnsentText, texts: &UnsentTextList, accounts: &AccountsWithUnsent) {
    let _ = format!("{text:?} {texts:?} {accounts:?}");
    let _ = format!("{text} {texts} {accounts}");
}

fn main() {}
