// SPDX-License-Identifier: AGPL-3.0-only
//! A `KeyFileTarget` is not `Clone`: one target serves one mutation (card
//! PS-865, finding E1).
use pigeon_platform::profile_lock::ProfileLock;

fn probe(lock: &mut ProfileLock) {
    let target = lock.database_target();
    let _ = target.clone();
}

fn main() {}
