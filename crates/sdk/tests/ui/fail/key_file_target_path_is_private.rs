// SPDX-License-Identifier: AGPL-3.0-only
//! A `KeyFileTarget` gives no path back outside the platform: its
//! `into_path` is crate-private (card PS-865, finding E1).
use pigeon_platform::profile_lock::ProfileLock;

fn probe(lock: &mut ProfileLock) {
    let _ = lock.database_target().into_path();
}

fn main() {}
