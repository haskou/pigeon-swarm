// SPDX-License-Identifier: AGPL-3.0-only
//! One created directory reaches one mode change: the token is moved by the
//! first one.
use pigeon_fsio::data_dir::{CreatedDir, restrict_created_dir};
use std::os::fd::OwnedFd;

fn probe(created: CreatedDir, leaf: &OwnedFd, other: &OwnedFd) {
    let _ = restrict_created_dir(created, leaf);
    let _ = restrict_created_dir(created, other);
}

fn main() {}
