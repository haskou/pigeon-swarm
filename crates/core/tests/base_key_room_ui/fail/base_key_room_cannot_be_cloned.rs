// SPDX-License-Identifier: AGPL-3.0-only
//! A `BaseKeyRoom` has no `Clone`: one decision lists one base key once.
use pigeon_core::base_key_list::BaseKeyRoom;

fn probe(room: &BaseKeyRoom) -> BaseKeyRoom {
    room.clone()
}

fn main() {}
