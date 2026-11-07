// SPDX-License-Identifier: AGPL-3.0-only
//! A product build has no way to mint a recorded attempt but the attempt list
//! (PS-966; PS-967: the mint now takes the profile lock as well).
use std::path::Path;

use pigeon_platform::keystore::{KeyLocator, RecordedAttempt};
use pigeon_platform::profile_lock::ProfileLock;

fn main() {
    let Ok(mut lock) = ProfileLock::acquire(Path::new("profile.db")) else {
        return;
    };
    let _attempt = RecordedAttempt::for_tests(&mut lock, KeyLocator::default());
}
