// SPDX-License-Identifier: AGPL-3.0-only
//! A lock that holds nothing, made by a dependent, would let it open a profile
//! with no single-open lock and skip the raised wrap and the clean-up.

use pigeon_key_protection::{error::KeyProtectionError, held_lock::FileLock};
use pigeon_platform::profile_lock::ProfileLock;

struct NoLock;

impl FileLock for NoLock {
    fn profile_lock(&mut self) -> Result<&mut ProfileLock, KeyProtectionError> {
        Err(KeyProtectionError::AlreadyOpen)
    }

    fn into_profile_lock(self: Box<Self>) -> Result<ProfileLock, KeyProtectionError> {
        Err(KeyProtectionError::AlreadyOpen)
    }
}

fn main() {
    let _ = NoLock;
}
