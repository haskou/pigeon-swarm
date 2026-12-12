// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmed remove-anyway of the T1 attempt list, as one SDK entry (spec
//! section 3.15.7, "Remove anyway"; ADR 0008 section 2.10): the call and its
//! order are `pigeon_key_protection::remove_anyway`; this module gives its
//! errors the profile's type.

use std::path::Path;

use pigeon_key_protection::remove_anyway::{self, ForgetFailure, ForgetOutcome};

use crate::profile::ProfileError;

/// Why [`forget_key_store_attempts`] ended with an error. Nothing was forgotten
/// in any of these cases. No variant carries a name or a path. The three places a
/// call can fail are the whole of the order of the call: the lock, the list and
/// its writes, and the answer; the payloads that can grow are [`ProfileError`]
/// and the error of `confirm`.
#[derive(Debug, thiserror::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the three stages of the forget command (lock, attempts, confirm), each with its own payload type, which a caller must each map"
)]
pub enum ForgetError<E: std::error::Error + 'static> {
    /// The profile lock could not be taken: another handle or process holds it
    /// ([`ProfileError::AlreadyOpen`]), the target is refused, or the lock file
    /// cannot be made.
    #[error(transparent)]
    Lock(ProfileError),
    /// The attempt list or the locator of the profile could not be read, or a
    /// write of the call failed (always a [`ProfileError::Store`]). A failed write
    /// leaves every entry of the call in the list.
    #[error(transparent)]
    Attempts(ProfileError),
    /// `confirm` failed: the answer could not be read.
    #[error(transparent)]
    Confirm(E),
}

impl<E: std::error::Error + 'static> From<ForgetFailure<E>> for ForgetError<E> {
    fn from(failure: ForgetFailure<E>) -> Self {
        match failure {
            ForgetFailure::Lock(error) => Self::Lock(error.into()),
            ForgetFailure::Attempts(error) => Self::Attempts(error.into()),
            ForgetFailure::Confirm(error) => Self::Confirm(error),
        }
    }
}

/// Forgets the unfinished key store set-ups of the profile at `database_path`
/// whose key store no longer answers, after `confirm` returned `Ok(true)` (no
/// lock held, no password). Asked once per entry spec section 3.15.7 lets go
/// (bound 3.15.5).
///
/// # Errors
/// `Lock`, `Attempts`, `Confirm`.
pub fn forget_key_store_attempts<E: std::error::Error + 'static>(
    database_path: &Path,
    confirm: impl FnOnce(usize) -> Result<bool, E>,
) -> Result<ForgetOutcome, ForgetError<E>> {
    Ok(remove_anyway::forget_key_store_attempts(
        database_path,
        confirm,
    )?)
}

#[cfg(test)]
mod tests {
    use std::io;

    use pigeon_key_protection::error::KeyProtectionError;

    use super::*;

    #[test]
    fn each_stage_of_a_failed_call_keeps_its_place_and_its_profile_error() {
        let lock: ForgetError<io::Error> =
            ForgetFailure::Lock(KeyProtectionError::AlreadyOpen).into();
        let attempts: ForgetError<io::Error> =
            ForgetFailure::Attempts(KeyProtectionError::RecordMissing).into();
        let confirm: ForgetError<io::Error> =
            ForgetFailure::Confirm(io::Error::other("no answer")).into();

        assert!(matches!(lock, ForgetError::Lock(ProfileError::AlreadyOpen)));
        assert!(matches!(
            attempts,
            ForgetError::Attempts(ProfileError::RecordMissing)
        ));
        assert!(matches!(confirm, ForgetError::Confirm(_)));
    }

    #[test]
    fn a_path_with_no_attempt_list_has_nothing_to_forget_and_asks_nobody() {
        let directory = tempfile::tempdir().unwrap();

        let outcome = forget_key_store_attempts(&directory.path().join("profile.db"), |_| {
            Err::<bool, io::Error>(io::Error::other("asked"))
        });

        assert!(
            matches!(outcome, Ok(ForgetOutcome::NothingToForget)),
            "{:?}",
            outcome.err()
        );
    }
}
