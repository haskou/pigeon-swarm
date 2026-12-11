// SPDX-License-Identifier: AGPL-3.0-only
//! The bare writer of a seen-base-key row is private to `pigeon-store`: a row stored without its
//! list would grow the profile past the room rule of `pigeon_core::base_key_list`, so the SDK
//! stores a row only through `seen_base_keys::insert_listed_in` and a decided room.
use pigeon_store::database::Transaction;
use pigeon_store::seen_base_keys::BaseKeyEntry;

fn probe(transaction: &Transaction<'_>, key: &BaseKeyEntry) {
    let _ = pigeon_store::seen_base_keys::insert_in(transaction, key);
}

fn main() {}
