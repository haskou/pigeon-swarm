// SPDX-License-Identifier: AGPL-3.0-only
//! The tier of a first run (ADR 0008 section 2.3 rule 3).
//!
//! T0 if the hardware adapter of this target reports a key (none does until the
//! hardware adapters are built: `hardware_availability` answers `Absent`), else T1
//! if the OS credential store answers, else T2. A store that may be there but
//! cannot answer now never selects a lower tier by itself: only the explicit
//! [`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`] of the caller does, and
//! only on such an answer (a healthy store stays T1, an absent one T2).

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
use pigeon_platform::keystore::{self, TemporaryReason};

use super::{
    super::{Environment, ProfileError},
    plan,
};
use crate::error::ProtectionCause;

/// What a first run does when the OS credential store cannot answer now (ADR
/// 0008 section 2.3 rules 1 and 3). An explicit input of the caller, never
/// derived from an error: no `Default`, no parse, so a caller that does not
/// name it cannot get the password-only tier on a machine whose store answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two choices of the first run (follow the selection, or password only if the store cannot answer)"
)]
pub enum FirstRunChoice {
    /// Follow the selection: a store that cannot answer now is a temporary
    /// error, the user retries, and nothing is written but the record of the
    /// attempt.
    FollowSelection,
    /// The user chose the password-only tier (T2) for the case that the store
    /// cannot answer now: a temporary failure of the T1 set-up that wrote
    /// nothing but the record of its attempt creates a T2 profile in the same
    /// call. A store that answers stays T1, a machine without one T2, and once
    /// the T1 key file began to be written there is no fallback.
    PasswordOnlyIfStoreCannotAnswer,
}

/// The tier a first run writes: what the selection and the choice gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolvedTier {
    /// T1, through the attempt list and the OS credential store.
    OsKeychain,
    /// T2, password only.
    PasswordOnly,
}

/// The tier of a first run under `choice`, asking the T1 store of `environment`
/// once (`available`) when the hardware answer is `Absent`. Errors:
/// `Protection` with a temporary factor error: `WrongAdapter` when the hardware
/// reports a key (no T0 adapter is built), or the reason of a store that cannot
/// answer.
pub(crate) fn first_run_tier(
    environment: &Environment,
    choice: FirstRunChoice,
) -> Result<ResolvedTier, ProfileError> {
    tier_of(plan::selection(environment), choice)
}

/// The tier `selected` gives under `choice`. The choice acts only on a store
/// that cannot answer: never on a hardware key, never on a store that answered.
pub(super) fn tier_of(
    selected: keystore::FirstRunTier,
    choice: FirstRunChoice,
) -> Result<ResolvedTier, ProfileError> {
    match selected {
        keystore::FirstRunTier::Hardware => Err(temporary(TemporaryReason::WrongAdapter)),
        keystore::FirstRunTier::OsKeychain => Ok(ResolvedTier::OsKeychain),
        keystore::FirstRunTier::PasswordOnly => Ok(ResolvedTier::PasswordOnly),
        keystore::FirstRunTier::Retry(reason) => match choice {
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer => Ok(ResolvedTier::PasswordOnly),
            FirstRunChoice::FollowSelection => Err(temporary(reason)),
        },
    }
}

/// The temporary factor error of `reason`: the user retries (section 2.3 rule
/// 1), nothing is sent to the seed.
pub(super) const fn temporary(reason: TemporaryReason) -> ProfileError {
    ProfileError::Protection(ProtectionCause(LocalProtectionError::Factor(
        FactorError::Temporary(reason),
    )))
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
    use pigeon_platform::keystore::{self, TemporaryReason};

    use super::{FirstRunChoice, ProfileError, ResolvedTier, tier_of};
    use crate::error::ProtectionCause;

    const CHOICES: [FirstRunChoice; 2] = [
        FirstRunChoice::FollowSelection,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    ];

    fn is_temporary(result: &Result<ResolvedTier, ProfileError>, reason: TemporaryReason) -> bool {
        matches!(
            result,
            Err(ProfileError::Protection(ProtectionCause(LocalProtectionError::Factor(
                FactorError::Temporary(answered)
            )))) if *answered == reason
        )
    }

    #[test]
    fn a_hardware_key_is_wrong_adapter_whatever_the_choice() {
        for choice in CHOICES {
            let tier = tier_of(keystore::FirstRunTier::Hardware, choice);
            assert!(
                is_temporary(&tier, TemporaryReason::WrongAdapter),
                "{choice:?}"
            );
        }
    }

    #[test]
    fn a_store_that_answered_gives_its_tier_whatever_the_choice() {
        for choice in CHOICES {
            assert!(matches!(
                tier_of(keystore::FirstRunTier::OsKeychain, choice),
                Ok(ResolvedTier::OsKeychain)
            ));
            assert!(matches!(
                tier_of(keystore::FirstRunTier::PasswordOnly, choice),
                Ok(ResolvedTier::PasswordOnly)
            ));
        }
    }

    #[test]
    fn a_store_that_cannot_answer_is_temporary_unless_the_caller_chose_password_only() {
        let reason = TemporaryReason::StoreLocked;
        let followed = tier_of(
            keystore::FirstRunTier::Retry(reason),
            FirstRunChoice::FollowSelection,
        );
        let chosen = tier_of(
            keystore::FirstRunTier::Retry(reason),
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
        );

        assert!(is_temporary(&followed, reason));
        assert!(matches!(chosen, Ok(ResolvedTier::PasswordOnly)));
    }
}
