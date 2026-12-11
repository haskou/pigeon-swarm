// SPDX-License-Identifier: AGPL-3.0-only
//! The store cannot build a `BaseKeyRoom` for a list it wants to grow: the field is private to
//! `pigeon_core::base_key_list`, so a base key is listed only with a decided room.
use pigeon_core::base_key_list::{BaseKeyListRead, BaseKeyOwner, BaseKeyRoom};
use pigeon_store::database::Transaction;
use pigeon_store::seen_base_keys::{BaseKeyEntry, insert_listed_in};

fn probe(transaction: &Transaction<'_>, key: &BaseKeyEntry) {
    let room = BaseKeyRoom {
        read: BaseKeyListRead::new(BaseKeyOwner::Accepted([0; 32]), None, 254, Vec::new()),
    };
    let _ = insert_listed_in(transaction, room, key);
}

fn main() {}
