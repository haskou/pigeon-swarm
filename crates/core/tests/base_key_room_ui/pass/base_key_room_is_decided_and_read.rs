// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shape: `base_key_room` decides on the read a caller made, the owner is named by
//! the room and `into_read` hands the facts over once. The control of the `base_key_room_*`
//! failures.
use pigeon_core::base_key_list::{
    AccountBaseKeyCap, BaseKeyListRead, BaseKeyOwner, BaseKeysFull, base_key_room,
};

fn probe(read: BaseKeyListRead) {
    match base_key_room(AccountBaseKeyCap::FULL, read) {
        Err(BaseKeysFull) => {}
        Ok(room) => {
            let _owner: BaseKeyOwner = *room.owner();
            let _read: BaseKeyListRead = room.into_read();
        }
    }
}

fn main() {}
