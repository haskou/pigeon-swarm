// SPDX-License-Identifier: AGPL-3.0-only
//! A `KeyFileTarget` cannot be built outside the platform: its fields are
//! private, so only `&mut ProfileLock` mints one (card PS-865, finding E1).
use pigeon_platform::key_files::{KeyFileTarget, TargetRole};
use pigeon_platform::profile_lock::ProfileLock;
use std::path::PathBuf;

fn probe(lock: &mut ProfileLock) -> KeyFileTarget<'_> {
    KeyFileTarget {
        _lock: lock,
        path: PathBuf::from("profile.db.rootkey"),
        role: TargetRole::Database,
    }
}

fn main() {}
