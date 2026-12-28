// SPDX-License-Identifier: AGPL-3.0-only
//! What the history tests share: two accounts, a writer of sent messages and the
//! texts of a page.

use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::mothers;
use pigeon_crypto::seed::Seed;
use pigeon_store::contacts::{ContactRecord, SignedRecord, replace};
use pigeon_store::correspondents;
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
                    &pigeon_store::history::SentRow::to_one_device(),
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

const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// A seed of 64 characters of `[0-9a-z]` that ends in `number` in base 36, so each number is
/// another account.
pub(crate) fn seed_bytes(prefix: u8, number: u32) -> [u8; 64] {
    let mut text = [prefix; 64];
    let mut rest = number;
    for byte in text[48..].iter_mut().rev() {
        *byte = DIGITS[(rest % 36) as usize];
        rest /= 36;
    }
    text
}

/// The account of seed number `number`, whose post-quantum key hash is `pq_hash` and that has
/// no keys of its own to match: an account with no contact.
pub(crate) fn account_number(prefix: u8, number: u32, pq_hash: &IdentityPqKeyHash) -> AccountId {
    let seed = Seed::from_provisioning(&seed_bytes(prefix, number)).unwrap();
    AccountId::of(&seed.identity().unwrap().public_key().unwrap(), pq_hash)
}

/// Stores a contact of the account of `seed`: its real identity document, pinned to its own key.
pub(crate) fn store_contact(database: &Database, seed: &[u8]) -> AccountId {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let account = *signer.keys().account_id();
    let record = ContactRecord::new(
        &account,
        signer.keys().identity_pq_public_key().clone(),
        SignedRecord::new(1, signer.identity_doc(1, Vec::new(), None).unwrap()).unwrap(),
        SignedRecord::new(1, b"list".to_vec()).unwrap(),
    );
    replace(database, &account, None, &record).unwrap();
    account
}

/// An accepted contact: the contact of seed number `number` and its correspondent record.
pub(crate) fn store_real_contact(database: &Database, number: u32) -> AccountId {
    let account = store_contact(database, &seed_bytes(b'c', number));
    correspondents::add_for_a_test(database, &account).unwrap();
    account
}
