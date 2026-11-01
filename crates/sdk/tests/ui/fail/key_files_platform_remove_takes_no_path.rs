// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon_platform::key_files::remove` takes a target minted under the
//! profile lock, not a path, for every crate that depends on the platform
//! (card PS-865, finding E2).
use std::path::Path;

fn probe() {
    let _ = pigeon_platform::key_files::remove(Path::new("profile.db.rootkey"));
}

fn main() {}
