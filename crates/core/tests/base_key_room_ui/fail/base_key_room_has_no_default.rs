// SPDX-License-Identifier: AGPL-3.0-only
//! A `BaseKeyRoom` has no `Default`: no empty room stands for a list that was not decided.
use pigeon_core::base_key_list::BaseKeyRoom;

fn probe() -> BaseKeyRoom {
    BaseKeyRoom::default()
}

fn main() {}
