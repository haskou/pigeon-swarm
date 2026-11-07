// SPDX-License-Identifier: AGPL-3.0-only
//! A product build mints a prepared name only in a T1 adapter and a recorded
//! attempt only in the durable write of the attempt list (PS-967, SL-HOLD-PS967 T1
//! and T3): neither test mint resolves.
use std::path::Path;

use pigeon_platform::keystore::{KeyLocator, PreparedLocator, RecordedAttempt};
use pigeon_platform::profile_lock::ProfileLock;

fn main() {
    let _prepared = PreparedLocator::for_tests(KeyLocator::default());
    let Ok(mut lock) = ProfileLock::acquire(Path::new("profile.db")) else {
        return;
    };
    let _attempt = RecordedAttempt::for_tests(&mut lock, KeyLocator::default());
}
