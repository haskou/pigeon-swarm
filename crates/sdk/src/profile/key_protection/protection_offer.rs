// SPDX-License-Identifier: AGPL-3.0-only
//! What this device can offer to the key protection of a new profile, for the
//! first-run screen (ADR 0008 sections 2.3 rule 3 and 2.9 rule 1).
//!
//! An advisory answer, three facts and nothing else: the password rule of the
//! platform, the tier the selection gives (or that the user retries), and
//! whether the no-password mode is offered. It writes nothing, records no
//! attempt and asks the security chip and the T1 store at most once each. A creation never
//! takes the offer as input, it runs the selection again, so a stale offer cannot make a
//! profile weaker than the selection of that moment.

use pigeon_crypto::local_protection::PasswordRule;
use pigeon_key_protection::plan::offered_level;

use super::ProtectionLevel;
use crate::profile::{Profile, ProfileError, environment::ProfileEnvironment};

/// The tier a first run would write, as the selection of this moment gives it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TierOffer {
    /// The selection gives this tier and the first run writes it by default.
    Selected(ProtectionLevel),
    /// A chip or a store that may be there cannot answer now: the user retries. There is
    /// no default tier, so a temporary answer never offers a lower one; the
    /// password-only tier is an explicit choice of the creation
    /// ([`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`](super::FirstRunChoice)).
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

    /// Whether the unlock without a password is offered: `false` until an
    /// adapter reports `Presence::Enforced` for its key, and never where the
    /// password rule is mandatory (ADR 0008 section 2.9 rule 1, decision D3 of
    /// section 2.5). No such adapter is built.
    #[must_use]
    pub const fn no_password_offered(&self) -> bool {
        false
    }
}

impl Profile {
    /// What this device can offer to the key protection of a new profile: the
    /// password rule of this build, the tier the first-run selection gives and
    /// whether the no-password mode is offered. Asks the security chip and then
    /// the T1 store of `environment` at most once each (`available`), writes
    /// nothing and records no attempt.
    ///
    /// # Errors
    /// None today: a chip or a store that cannot answer is [`TierOffer::Retry`].
    pub fn protection_offer_in(
        environment: &ProfileEnvironment,
    ) -> Result<ProtectionOffer, ProfileError> {
        let tiers = match offered_level(&environment.environment().ports()) {
            Some(level) => TierOffer::Selected(level),
            None => TierOffer::Retry,
        };
        Ok(ProtectionOffer {
            password_rule: PasswordRule::CURRENT,
            tiers,
        })
    }
}
