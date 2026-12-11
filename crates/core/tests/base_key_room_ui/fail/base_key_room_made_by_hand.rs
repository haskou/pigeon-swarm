// SPDX-License-Identifier: AGPL-3.0-only
//! A `BaseKeyRoom` cannot be built with a struct expression: its field is private to
//! `pigeon_core::base_key_list`, so only `base_key_room` makes one and no caller lists a key in
//! a list at its cap.
use pigeon_core::base_key_list::{BaseKeyListRead, BaseKeyOwner, BaseKeyRoom};

fn probe() -> BaseKeyRoom {
    BaseKeyRoom {
        read: BaseKeyListRead::new(BaseKeyOwner::Accepted([0; 32]), None, 254, Vec::new()),
    }
}

fn main() {}
