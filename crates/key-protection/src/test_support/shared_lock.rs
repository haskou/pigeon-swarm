// SPDX-License-Identifier: AGPL-3.0-only
//! The lock of a test that plays a second process on a profile file another
//! handle holds ([`SharedLock`]). It holds nothing: an unlock under it stores no
//! raised wrap, a clean-up removes nothing, and a creation or a password change
//! is refused as `AlreadyOpen`.

use pigeon_platform::profile_lock::ProfileLock;

use crate::{error::KeyProtectionError, held_lock::FileLock};

/// The handle that holds no lock, for a test that plays a second process.
#[derive(Debug, Clone, Copy, Default)]
pub struct SharedLock;

impl crate::held_lock::sealed::Sealed for SharedLock {}

impl FileLock for SharedLock {
    fn profile_lock(&mut self) -> Result<&mut ProfileLock, KeyProtectionError> {
        Err(KeyProtectionError::AlreadyOpen)
    }

    fn into_profile_lock(self: Box<Self>) -> Result<ProfileLock, KeyProtectionError> {
        Err(KeyProtectionError::AlreadyOpen)
    }
}
