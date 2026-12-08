// SPDX-License-Identifier: AGPL-3.0-only
//! `into_read` takes the `BaseKeyRoom` by value: a room is read out once, and a second use needs
//! a new `base_key_room` call.
use pigeon_core::base_key_list::BaseKeyRoom;

fn probe(room: BaseKeyRoom) {
    let _ = room.into_read();
    let _ = room.into_read();
}

fn main() {}
