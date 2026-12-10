// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the Linux-only failing cases: create, open, then restrict
//! the directory this call created, through its descriptor.
use pigeon_fsio::data_dir::{
    CreatedDir, create_private_dir, open_dir_nofollow, restrict_created_dir,
};
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

fn prepare(resolved: &Path) -> io::Result<OwnedFd> {
    let created: Option<CreatedDir> = create_private_dir(resolved)?;
    let leaf = open_dir_nofollow(resolved)?;
    if let Some(created) = created {
        restrict_created_dir(created, &leaf)?;
    }
    Ok(leaf)
}

fn main() {
    let _shape = prepare;
}
