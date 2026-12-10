// SPDX-License-Identifier: AGPL-3.0-only
//! The mode of a data directory is set only on the one this call created,
//! through its open descriptor: the argument is the token of the create, never
//! a flag that any caller can set.
use pigeon_fsio::data_dir::restrict_created_dir;
use std::os::fd::OwnedFd;

fn probe(leaf: &OwnedFd) {
    let _ = restrict_created_dir(true, leaf);
}

fn main() {}
