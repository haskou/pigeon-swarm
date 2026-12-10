// SPDX-License-Identifier: AGPL-3.0-only
//! A `DirectoryCharter` has no `Default`: only `DirectoryStores::open_for` makes one.
use pigeon_node::directory::DirectoryCharter;

fn probe() {
    let _charter: DirectoryCharter = Default::default();
}

fn main() {}
