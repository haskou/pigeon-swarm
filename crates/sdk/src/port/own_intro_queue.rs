// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queue of this device, as one value that only a [`Profile`] makes
//! (ADR 0021 section 2.7, "Reading", and section 2.13).
//!
//! A read of the own intro queue is proved by the device authentication key
//! over the account, the device id and a node nonce. Passing those three as
//! separate arguments would let a caller read the queue of another device, or
//! sign for an account this profile is not bound to. [`OwnIntroQueue::of`]
//! takes all three from the profile instead: the account id the profile derived
//! when it opened, its device id and a borrow of its device key. There is no
//! constructor from raw parts, so an `OwnIntroQueue` of a stranger's queue
//! cannot be built.
//!
//! The value borrows the device key and holds a secret reference, so it has no
//! `Debug`, `Display`, `Serialize` or `Clone`.

use pigeon_crypto::{account::AccountId, device::DeviceId, device_auth::DeviceAuthKey};

use crate::profile::Profile;

/// The intro queue of the device a [`Profile`] holds: its account, its device
/// id and its device authentication key, borrowed.
pub struct OwnIntroQueue<'profile> {
    account_id: AccountId,
    device_id: DeviceId,
    auth_key: &'profile DeviceAuthKey,
}

impl<'profile> OwnIntroQueue<'profile> {
    /// The intro queue of the device `profile` holds.
    ///
    /// The account id is the one the profile derived at open, not one unsealed
    /// from the seed for this call (a read would otherwise unseal the seed
    /// every time). It cannot fail.
    #[must_use]
    pub fn of(profile: &'profile Profile) -> Self {
        Self {
            account_id: *profile.account_id(),
            device_id: profile.device_id(),
            auth_key: profile.device().auth_key(),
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

    /// The device key that proves the read. Never leaves the crate.
    pub(crate) const fn auth_key(&self) -> &'profile DeviceAuthKey {
        self.auth_key
    }

    /// A queue of the given parts, for unit tests that have no profile (a
    /// profile runs the production Argon2id). Not in the product build.
    #[cfg(test)]
    pub(crate) const fn for_test(
        account_id: AccountId,
        device_id: DeviceId,
        auth_key: &'profile DeviceAuthKey,
    ) -> Self {
        Self {
            account_id,
            device_id,
            auth_key,
        }
    }
}
