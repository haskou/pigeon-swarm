// SPDX-License-Identifier: AGPL-3.0-only
//! A `DirectoryCharter` cannot be cloned: one charter is one gate.
use pigeon_node::directory::DirectoryCharter;

fn probe(charter: DirectoryCharter) {
    let _again = charter.clone();
}

fn main() {}
