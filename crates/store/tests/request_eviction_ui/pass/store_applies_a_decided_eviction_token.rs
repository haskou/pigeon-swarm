// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shape: the store reads the count and the heads in a transaction, a rule decides
//! the token and the store applies it in the same transaction. The control of the
//! `store_cannot_make_an_eviction_token` and `eviction_token_applied_twice` failures.
use pigeon_core::{
    message_requests::{AccountBytes, Admission, RequestCap, admit},
    outbox::settings::OutboxSettings,
};
use pigeon_store::{
    database::Database,
    error::StoreError,
    message_requests::{count_in, evict_in, heads_in},
};

fn probe(database: &Database, settings: &OutboxSettings, newcomer: &AccountBytes) {
    let _: Result<(), StoreError> = database.transaction(|transaction| {
        let (count, heads) = (count_in(transaction)?, heads_in(transaction)?);
        if let Ok(Admission::Evict(token)) = admit(RequestCap::FULL, newcomer, count, &heads) {
            evict_in(transaction, settings, token, 1)?;
        }
        Ok(())
    });
}

fn main() {}
