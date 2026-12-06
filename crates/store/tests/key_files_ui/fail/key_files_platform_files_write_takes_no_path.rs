// SPDX-License-Identifier: AGPL-3.0-only
//! `PlatformFiles::write_atomically` takes a target
//! minted under the profile lock, not a path: overwriting
//! a key file by its raw path does not compile.
use pigeon_store::key_files::{FileSystem, PlatformFiles};
use std::path::Path;

fn probe() {
    let _ = PlatformFiles.write_atomically(Path::new("profile.db.rootkey"), b"garbage");
}

fn main() {}
