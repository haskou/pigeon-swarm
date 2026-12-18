// SPDX-License-Identifier: AGPL-3.0-only
//! The single-open lock of a profile file ([`HeldLock`]) and the trait the
//! operations of this crate take it by ([`FileLock`]). A product handle always
//! holds the lock: an unlock stores a raised wrap under it (ADR 0002 section
//! 2.5), and a skipped raise would leave old parameters unseen. The trait is
//! sealed, so no dependent can implement a handle that holds no lock: the one
//! other implementor, `test_support::shared_lock::SharedLock`, plays a second
//! process and exists only under the `test-support` feature, so no product
//! build can name it. The arms of the operations that handle a lock which is
//! not held (`Err` of [`FileLock::profile_lock`]) are reachable only from that
//! type. The marker of the seal is `pub(crate)` in a private module: the public
//! inventory lists no item of it, and a dependent cannot name it.

use std::path::Path;

use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_store::error::StoreError;

use crate::error::KeyProtectionError;

/// The lock of a profile file as the operations of this crate take it, held by
/// [`HeldLock`] and, for a test that plays a second process, by the double of
/// the `test-support` feature, which holds none. Sealed: only this crate
/// implements it.
#[expect(
    private_bounds,
    reason = "the seal: a dependent cannot name the marker, so it cannot implement the trait"
)]
pub trait FileLock: sealed::Sealed + Send + Sync {
    /// The lock to write under, or `AlreadyOpen` for a handle that does not hold
    /// it.
    ///
    /// # Errors
    /// `AlreadyOpen` for a handle that does not hold the lock (a test only).
    fn profile_lock(&mut self) -> Result<&mut ProfileLock, KeyProtectionError>;

    /// The lock itself, for its owner to release after the last use.
    ///
    /// # Errors
    /// `AlreadyOpen` for a handle that does not hold the lock (a test only).
    fn into_profile_lock(self: Box<Self>) -> Result<ProfileLock, KeyProtectionError>;
}

/// The single-open lock of a profile file as its owner holds it. Opaque: the
/// owner takes it, hands it to the operations of this crate and drops it last.
pub struct HeldLock(ProfileLock);

impl HeldLock {
    /// The lock `lock` of a profile file, held for as long as the handle lives.
    #[must_use]
    pub const fn held(lock: ProfileLock) -> Self {
        Self(lock)
    }

    /// Takes the single-open lock of the profile file at `database_path`.
    ///
    /// # Errors
    /// `AlreadyOpen` when another handle or process holds it, `TargetRefused`
    /// for a target the platform does not admit, `Store` for any other failure
    /// (the error kind only).
    pub fn take(database_path: &Path) -> Result<Self, KeyProtectionError> {
        take_profile_lock(database_path).map(Self::held)
    }
}

pub(crate) mod sealed {
    /// The marker that only this crate can name.
    pub(crate) trait Sealed {}
}

impl sealed::Sealed for HeldLock {}

impl FileLock for HeldLock {
    fn profile_lock(&mut self) -> Result<&mut ProfileLock, KeyProtectionError> {
        Ok(&mut self.0)
    }

    fn into_profile_lock(self: Box<Self>) -> Result<ProfileLock, KeyProtectionError> {
        Ok(self.0)
    }
}

/// The single-open lock of the profile file at `database_path`, for an
/// operation that holds it for its own span only.
///
/// # Errors
/// As [`HeldLock::take`].
pub(crate) fn take_profile_lock(database_path: &Path) -> Result<ProfileLock, KeyProtectionError> {
    ProfileLock::acquire(database_path).map_err(lock_error)
}

/// Maps the lock refusal to the typed error: a held lock is
/// [`KeyProtectionError::AlreadyOpen`] and carries nothing, a refused target is
/// [`KeyProtectionError::TargetRefused`], any other failure is an I/O error of
/// the store with only its kind.
fn lock_error(error: LockError) -> KeyProtectionError {
    match error {
        LockError::AlreadyHeld => KeyProtectionError::AlreadyOpen,
        LockError::TargetRefused(refused) => KeyProtectionError::TargetRefused(refused),
        LockError::Io(source) => StoreError::from(source).into(),
    }
}

#[cfg(test)]
mod tests {
    use pigeon_platform::{profile_lock::LockError, target_gate::TargetRefused};

    use super::{KeyProtectionError, lock_error};

    #[test]
    fn a_lock_refused_for_the_target_is_the_typed_refusal() {
        let mapped = lock_error(LockError::TargetRefused(TargetRefused));

        assert!(
            matches!(mapped, KeyProtectionError::TargetRefused(TargetRefused)),
            "{mapped:?}"
        );
    }

    #[test]
    fn a_lock_held_by_another_handle_is_the_already_open_error() {
        let mapped = lock_error(LockError::AlreadyHeld);

        assert!(
            matches!(mapped, KeyProtectionError::AlreadyOpen),
            "{mapped:?}"
        );
    }
}
