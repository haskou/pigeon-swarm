// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queue of this device, as one value that only a [`Profile`] makes (ADR 0021 section
//! 2.7, "Reading", and section 2.13).
//!
//! A read of the own intro queue names the account and the device id of this profile. Passing them
//! as separate arguments would let a caller read the queue of another device, so
//! [`OwnIntroQueue::of`] takes both from the profile: the account id it derived when it opened and
//! its device id. There is no constructor from raw parts, so an `OwnIntroQueue` of a stranger's
//! queue cannot be built. The value holds no key: the proof of a read and of a confirm is made by
//! the [`IntroSigner`](super::IntroSigner) the caller passes with it, which the profile hands out
//! once per proof (ADR 0028 section 2.5).

use pigeon_crypto::{account::AccountId, device::DeviceId};

use crate::profile::Profile;

#[cfg(test)]
mod tests;

/// The intro queue of the device a [`Profile`] holds: its account and its
/// device id.
pub struct OwnIntroQueue {
    account_id: AccountId,
    device_id: DeviceId,
}

impl OwnIntroQueue {
    /// The intro queue of the device `profile` holds.
    ///
    /// The account id is the one the profile derived at open, not one unsealed
    /// from the seed for this call (a read would otherwise unseal the seed
    /// every time). It cannot fail.
    #[must_use]
    pub fn of(profile: &Profile) -> Self {
        Self {
            account_id: *profile.account_id(),
            device_id: profile.crypto_device_id(),
        }
    }

    /// The account of the queue. Public data.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The device id of the queue, `1..=127`. Public data.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }
}
