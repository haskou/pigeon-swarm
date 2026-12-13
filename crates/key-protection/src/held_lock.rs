// SPDX-License-Identifier: AGPL-3.0-only
//! What a profile holds of the single-open lock of its file ([`HeldLock`]). A
//! product handle always holds it: an unlock stores a raised wrap under it (ADR
//! 0002 section 2.5), and a skipped raise would leave old parameters unseen. The
//! handle without the lock exists only through `HeldLock::shared_for_tests`, which is
//! compiled in a test build and under the `test-support` feature (the play of a
//! second process); every site of this crate handles that form: it stores no
//! raised wrap, creates no profile and removes no file.

use std::path::Path;

use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_store::error::StoreError;

use crate::error::KeyProtectionError;

/// The single-open lock of a profile file as its owner holds it. Opaque: the
/// owner takes it, hands it to the operations of this crate and drops it last.
///
/// The field is private to this module and is `None` only for the handle of
/// `HeldLock::shared_for_tests`, so no product constructor can make it.
pub struct HeldLock(Option<ProfileLock>);

impl HeldLock {
    /// The lock `lock` of a profile file, held for as long as the handle lives.
    #[must_use]
    pub const fn held(lock: ProfileLock) -> Self {
        Self(Some(lock))
    }

    /// Takes the single-open lock of the profile file at `database_path`.
    ///
    /// # Errors
    /// `AlreadyOpen` when another handle or process holds it, `TargetRefused`
    /// for a target the platform does not admit, `Store` for any other failure
    /// (the error kind only).
    pub fn take(database_path: &Path) -> Result<Self, KeyProtectionError> {
        ProfileLock::acquire(database_path)
            .map(Self::held)
            .map_err(lock_error)
    }

    /// The handle without the lock, for a test that plays a second process.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn shared_for_tests() -> Self {
        Self(None)
    }

    /// The lock itself, for its owner to release after the last use.
    ///
    /// # Errors
    /// `AlreadyOpen` for the handle without the lock (a test only).
    pub fn into_profile_lock(self) -> Result<ProfileLock, KeyProtectionError> {
        self.0.ok_or(KeyProtectionError::AlreadyOpen)
    }

    /// The lock when this handle holds it, `None` for the handle without the lock (a
    /// test only): the one way for the rest of the crate to ask whether it may
    /// write under the lock.
    pub(crate) fn held_mut(&mut self) -> Option<&mut ProfileLock> {
        self.0.as_mut()
    }

    /// The lock to write under, or `AlreadyOpen` for the handle without the lock
    /// (a test only).
    pub(crate) fn profile_lock(&mut self) -> Result<&mut ProfileLock, KeyProtectionError> {
        self.0.as_mut().ok_or(KeyProtectionError::AlreadyOpen)
    }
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
