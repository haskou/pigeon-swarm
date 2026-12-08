// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shape: the store reads the list in a transaction, the rule decides the room and
//! the store applies it in the same transaction. The control of the
//! `store_cannot_make_a_base_key_room` and `base_key_room_applied_twice` failures.
use pigeon_core::base_key_list::{AccountBaseKeyCap, base_key_room};
use pigeon_store::database::Database;
use pigeon_store::error::StoreError;
use pigeon_store::seen_base_keys::{BaseKeyEntry, insert_listed_in, read_list_in};

fn probe(database: &Database, account: &[u8; 32], key: &BaseKeyEntry) {
    let _: Result<(), StoreError> = database.transaction(|transaction| {
        let read = read_list_in(transaction, account, AccountBaseKeyCap::FULL)?;
        if let Ok(room) = base_key_room(AccountBaseKeyCap::FULL, read) {
            insert_listed_in(transaction, room, key)?;
        }
        Ok(())
    });
}

fn main() {}
