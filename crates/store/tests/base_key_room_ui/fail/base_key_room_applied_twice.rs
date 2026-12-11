// SPDX-License-Identifier: AGPL-3.0-only
//! A `BaseKeyRoom` is consumed by `insert_listed_in`: one decision lists one key, a second key
//! needs a new read and a new decision.
use pigeon_core::base_key_list::BaseKeyRoom;
use pigeon_store::database::Transaction;
use pigeon_store::seen_base_keys::{BaseKeyEntry, insert_listed_in};

fn probe(transaction: &Transaction<'_>, room: BaseKeyRoom, key: &BaseKeyEntry) {
    let _ = insert_listed_in(transaction, room, key);
    let _ = insert_listed_in(transaction, room, key);
}

fn main() {}
