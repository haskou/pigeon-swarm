// SPDX-License-Identifier: AGPL-3.0-only
//! The own account as a value only the own account can make, so the contact
//! exit of a served `DeviceList` refuses the own list by type (ADR 0027
//! section 2.2; holder SL-HOLD-PS1114, D2; review SL-PS1114-REV).
//!
//! [`ServedDeviceList::of_contact`](super::ServedDeviceList::of_contact) used
//! to take the own account as an `&AccountId`, which any caller could fill with
//! any account and so turn the refusal off. An [`OwnAccount`] has a private
//! field and no constructor from an `AccountId`, from bytes or from nothing
//! (no `Default`, no `Clone`, no `Deserialize`): it is made only from the
//! `Profile` that keeps the account, from the `Account` of a device, or from
//! the `Seed` the account derives from.
//!
//! The id inside is the `AccountId` of both identity keys, the classical and
//! the post-quantum one (spec section 3.13.7). No path builds it from the
//! classical key alone: the three constructors read it from the keys of a
//! profile, an account or a seed.

use pigeon_core::account::{Account, seed_account_keys};
use pigeon_crypto::{account::AccountId, seed::Seed};

use crate::{error::SdkError, profile::Profile};

/// The account this device, or this code, acts for. Made only by
/// [`Self::of_profile`], [`Self::of_account`] and [`Self::of_seed`]; read only
/// by the exits of a [`ServedDeviceList`](super::ServedDeviceList).
pub struct OwnAccount {
    /// Private: no code outside this module sets it, so no `AccountId` of a
    /// contact stands as the own account.
    account_id: AccountId,
}

impl OwnAccount {
    /// The account `profile` keeps.
    #[must_use]
    pub fn of_profile(profile: &Profile) -> Self {
        Self {
            account_id: *profile.account_id(),
        }
    }

    /// The account of a device.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] if the keys of the account cannot be derived.
    pub fn of_account(account: &Account) -> Result<Self, SdkError> {
        Ok(Self {
            account_id: account.account_id()?,
        })
    }

    /// The account `seed` derives.
    ///
    /// # Errors
    /// [`SdkError::Core`] if the keys of the seed cannot be derived.
    pub fn of_seed(seed: &Seed) -> Result<Self, SdkError> {
        let keys = seed_account_keys(seed)?;
        Ok(Self {
            account_id: *keys.account_id(),
        })
    }

    /// The account, for the exit of a served list that compares it.
    pub(super) const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Whether `id` is the own account: a compare of the fixed 32-byte
    /// `AccountId` of both identity keys. Never a test of the classical key
    /// alone, which many accounts share (`AccountId` v2, spec section 3.13.7).
    #[must_use]
    pub(crate) fn is(&self, id: &AccountId) -> bool {
        self.account_id == *id
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::{mothers, seed::Seed};

    use super::*;

    #[test]
    fn the_own_account_is_its_own_id_and_no_other() {
        let own = OwnAccount::of_seed(&Seed::from_provisioning(mothers::provisioning_a()).unwrap())
            .unwrap();
        let other =
            OwnAccount::of_seed(&Seed::from_provisioning(mothers::provisioning_b()).unwrap())
                .unwrap();

        assert!(own.is(&own.account_id));
        assert!(!own.is(&other.account_id));
    }
}
