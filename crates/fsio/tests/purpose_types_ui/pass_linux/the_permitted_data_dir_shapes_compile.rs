// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the Linux-only failing cases: create and restrict the
//! directory this call created through the descriptor its create opened, or
//! open the one that was there.
use pigeon_fsio::data_dir::{
    CreatedDir, create_private_dir, open_dir_nofollow, restrict_created_dir,
};
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

fn prepare(resolved: &Path) -> io::Result<OwnedFd> {
    let created: Option<CreatedDir> = create_private_dir(resolved)?;
    match created {
        Some(created) => restrict_created_dir(created),
        None => open_dir_nofollow(resolved),
    }
}

fn main() {
    let _shape = prepare;
}
