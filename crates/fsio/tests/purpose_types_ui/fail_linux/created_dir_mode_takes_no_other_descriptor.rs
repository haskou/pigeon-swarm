// SPDX-License-Identifier: AGPL-3.0-only
//! The mode is set on the descriptor that the create opened, which the token
//! holds: no caller hands in a descriptor of its own.
use pigeon_fsio::data_dir::{CreatedDir, restrict_created_dir};
use std::os::fd::OwnedFd;

fn probe(created: CreatedDir, other: &OwnedFd) {
    let _ = restrict_created_dir(created, other);
}

fn main() {}
