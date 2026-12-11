// SPDX-License-Identifier: AGPL-3.0-only
//! What the history tests share: two accounts, a writer of sent messages and the
//! texts of a page.

use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::mothers;
use pigeon_store::database::{Database, Transaction};
use pigeon_store::error::StoreError;
use pigeon_store::history::{self, Cursor, Page};

/// The account of test account A.
pub(crate) fn account_a() -> AccountId {
    *mothers::account_keys_a().unwrap().account_id()
}

/// The account of test account B.
pub(crate) fn account_b() -> AccountId {
    *mothers::account_keys_b().unwrap().account_id()
}

/// Stores `texts` as messages the user sent to `account`, oldest first, in one
/// transaction; the local time of message `n` is `n` milliseconds.
pub(crate) fn send_all(database: &Database, account: &AccountId, texts: &[&str]) {
    database
        .transaction(|transaction| {
            for (time, text) in (0_u64..).zip(texts) {
                history::record_sent(
                    transaction,
                    &HistorySettings::default(),
                    account,
                    time,
                    text.as_bytes(),
                )?;
            }
            Ok::<(), StoreError>(())
        })
        .unwrap();
}

/// One page of `account`, or the error.
pub(crate) fn read(
    database: &Database,
    account: &AccountId,
    cursor: Option<Cursor>,
    rows: usize,
) -> Result<Page, StoreError> {
    history::page(database, account, cursor, rows)
}

/// The texts of a page, in the order of the page.
pub(crate) fn texts(page: &Page) -> Vec<String> {
    page.messages()
        .iter()
        .map(|message| String::from_utf8(message.text().to_vec()).unwrap())
        .collect()
}

/// The deletion of the conversation with `account`, with the default outbox settings and the
/// time 100: what the copies of the outbox that carry its texts end at.
pub(crate) fn delete_conversation(
    transaction: &Transaction<'_>,
    account: &AccountId,
) -> Result<(), StoreError> {
    history::delete_conversation(transaction, account, &OutboxSettings::default(), 100)
}
