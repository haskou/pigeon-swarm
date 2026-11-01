// SPDX-License-Identifier: AGPL-3.0-only
//! `PlatformFiles::remove` takes a target minted under the profile lock, not a
//! path: a raw path to a key file does not compile (card PS-865, finding E1).
use pigeon_store::key_files::{FileSystem, PlatformFiles};
use std::path::Path;

fn probe() {
    let _ = PlatformFiles.remove(Path::new("profile.db.rootkey"));
}

fn main() {}
