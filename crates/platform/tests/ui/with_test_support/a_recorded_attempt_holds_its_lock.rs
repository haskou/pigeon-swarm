// SPDX-License-Identifier: AGPL-3.0-only
//! A recorded attempt owns the borrow of its profile lock (PS-967, SL-HOLD-PS967
//! T1): the lock can be neither dropped nor borrowed again while it lives.
use std::path::Path;

use pigeon_platform::keystore::{KeyLocator, RecordedAttempt};
use pigeon_platform::profile_lock::ProfileLock;

fn main() {
    let Ok(mut lock) = ProfileLock::acquire(Path::new("profile.db")) else {
        return;
    };
    let attempt = RecordedAttempt::for_tests(&mut lock, KeyLocator::default());
    let _target = lock.database_target();
    drop(lock);
    drop(attempt);
}
