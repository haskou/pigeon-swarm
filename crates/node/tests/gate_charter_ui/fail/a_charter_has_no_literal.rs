// SPDX-License-Identifier: AGPL-3.0-only
//! A second mint: a `DirectoryCharter` cannot be written outside `directory::stores`, whose
//! `DirectoryStores::open_for` makes the one charter of a node from its validated configuration.
//! The field is private, so this holds for every other module of `pigeon-node` too.
use pigeon_node::directory::DirectoryCharter;

fn probe() {
    let _charter = DirectoryCharter(());
}

fn main() {}
