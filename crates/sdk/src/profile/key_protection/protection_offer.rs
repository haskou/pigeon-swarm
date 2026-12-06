// SPDX-License-Identifier: AGPL-3.0-only
//! What this device can offer to the key protection of a new profile, for the
//! first-run screen (ADR 0008 sections 2.3 rule 3 and 2.9 rule 1).
//!
//! An advisory answer, three facts and nothing else: the password rule of the
//! platform, the tier the selection gives (or that the user retries), and
//! whether the no-password mode is offered. It writes nothing, records no
//! attempt and asks the T1 store at most once. A creation never takes the offer
//! as input, it runs the selection again, so a stale offer cannot make a
//! profile weaker than the selection of that moment.

use pigeon_crypto::local_protection::PasswordRule;
use pigeon_platform::keystore::FirstRunTier as SelectedTier;

use super::{
    FirstRunChoice, ProtectionLevel,
    plan::{FirstRunTier, selection, tier_of},
};
use crate::profile::{Profile, ProfileError, environment::ProfileEnvironment};

/// The tier a first run would write, as the selection of this moment gives it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierOffer {
    /// The selection gives this tier and the first run writes it by default.
    Selected(ProtectionLevel),
    /// A store that may be there cannot answer now: the user retries. There is
    /// no default tier, so a temporary answer never offers a lower one; the
    /// password-only tier is an explicit choice of the creation
    /// ([`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`]).
    Retry,
}

/// The facts the first-run screen needs about this device.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectionOffer {
    password_rule: PasswordRule,
    tiers: TierOffer,
}

impl ProtectionOffer {
    /// Whether the password is optional on this platform: a capability of the
    /// build, never a user choice.
    #[must_use]
    pub const fn password_rule(&self) -> PasswordRule {
        self.password_rule
    }

    /// The tier the selection gives, or that the user retries.
    #[must_use]
    pub const fn tiers(&self) -> TierOffer {
        self.tiers
    }

    /// Whether the unlock without a password is offered. Always `false` while
    /// no adapter reports `Presence::Enforced` (no T0 adapter with a presence
    /// policy is built; ADR 0008 section 2.9). Once one does, `true` only when
    /// the password rule is optional, the adapter reports `Presence::Enforced`
    /// for the key and `check_mode` accepts the pair (no password, kind). Never
    /// on Linux: the password rule is mandatory there and `check_mode` refuses
    /// no password with `0x04`.
    #[must_use]
    pub const fn no_password_offered(&self) -> bool {
        false
    }
}

impl Profile {
    /// What this device can offer to the key protection of a new profile: the
    /// password rule of this build, the tier the first-run selection gives and
    /// whether the no-password mode is offered. Asks the T1 store of
    /// `environment` at most once (`available`), writes nothing and records no
    /// attempt.
    ///
    /// # Errors
    /// `Protection` with a temporary factor error: `WrongAdapter` when the
    /// hardware reports a key (no T0 adapter is built).
    pub fn protection_offer_in(
        environment: &ProfileEnvironment,
    ) -> Result<ProtectionOffer, ProfileError> {
        let tiers = offered_tiers(selection(environment.environment()))?;
        Ok(ProtectionOffer {
            password_rule: PasswordRule::CURRENT,
            tiers,
        })
    }
}

/// The tier offer of `selected`, through the one rule of the first run
/// ([`tier_of`] under `FollowSelection`): the tier it gives is the default, a
/// store that cannot answer is the retry, and a hardware key is the refusal
/// that the creation gives.
fn offered_tiers(selected: SelectedTier) -> Result<TierOffer, ProfileError> {
    match tier_of(selected, FirstRunChoice::FollowSelection) {
        Ok(FirstRunTier::OsKeychain) => Ok(TierOffer::Selected(ProtectionLevel::SystemLogin)),
        Ok(FirstRunTier::PasswordOnly) => Ok(TierOffer::Selected(ProtectionLevel::PasswordOnly)),
        Err(_) if matches!(selected, SelectedTier::Retry(_)) => Ok(TierOffer::Retry),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
    use pigeon_platform::keystore::TemporaryReason;

    use super::{ProfileError, ProtectionLevel, SelectedTier, TierOffer, offered_tiers};
    use crate::error::ProtectionCause;

    const REASONS: [TemporaryReason; 3] = [
        TemporaryReason::StoreLocked,
        TemporaryReason::ServiceUnavailable,
        TemporaryReason::Unclassified,
    ];

    #[test]
    fn a_tier_the_first_run_gives_is_the_default_and_nothing_else_is() {
        assert_eq!(
            offered_tiers(SelectedTier::OsKeychain).unwrap(),
            TierOffer::Selected(ProtectionLevel::SystemLogin)
        );
        assert_eq!(
            offered_tiers(SelectedTier::PasswordOnly).unwrap(),
            TierOffer::Selected(ProtectionLevel::PasswordOnly)
        );
    }

    #[test]
    fn a_store_that_cannot_answer_is_the_retry_never_a_default() {
        for reason in REASONS {
            assert_eq!(
                offered_tiers(SelectedTier::Retry(reason)).unwrap(),
                TierOffer::Retry,
                "{reason:?}"
            );
        }
    }

    #[test]
    fn a_hardware_key_is_the_refusal_of_the_first_run() {
        let refused = offered_tiers(SelectedTier::Hardware).unwrap_err();

        assert!(matches!(
            refused,
            ProfileError::Protection(ProtectionCause(LocalProtectionError::Factor(
                FactorError::Temporary(TemporaryReason::WrongAdapter)
            )))
        ));
    }
}
