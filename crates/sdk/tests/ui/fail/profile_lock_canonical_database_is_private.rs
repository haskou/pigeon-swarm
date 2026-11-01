// SPDX-License-Identifier: AGPL-3.0-only
//! The canonical database path a lock was taken for stays inside the
//! platform: no other crate reads a path from a lock (card PS-865).
use pigeon_platform::profile_lock::ProfileLock;

fn probe(lock: &ProfileLock) {
    let _ = lock.canonical_database();
}

fn main() {}
