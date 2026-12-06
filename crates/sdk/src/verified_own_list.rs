// SPDX-License-Identifier: AGPL-3.0-only
//! The own `DeviceList` that verified under the account's keys, as a witness a client carries.
//!
//! It wraps the `pigeon-core` witness and has one maker, [`VerifiedOwnList::verify`], which
//! delegates to the one verification, so the bytes and the list cannot disagree and no list that
//! did not verify is held. The wrapper holds no key and has no unchecked constructor.

use crate::identifiers::DeviceSet as SdkDeviceSet;
use pigeon_core::own_list::VerifiedOwnList as CoreVerifiedOwnList;
use pigeon_crypto::{
    error::RecordError,
    identity_records::{AccountKeys, device_list::DeviceSet},
};

/// A `DeviceList` of the account that verified under the account's keys with no held list joined
/// in, with the exact bytes that verified. Public data.
#[derive(Clone, Debug)]
pub struct VerifiedOwnList(CoreVerifiedOwnList);

impl VerifiedOwnList {
    /// Verifies `bytes` under `keys`, the account's keys, by the rules a receiver applies, with no
    /// held list.
    ///
    /// # Errors
    /// The [`RecordError`] of the first check that fails.
    pub(crate) fn verify(bytes: Vec<u8>, keys: &AccountKeys) -> Result<Self, RecordError> {
        CoreVerifiedOwnList::verify(bytes, keys).map(Self)
    }

    /// The bytes as they verified.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }

    /// The version of the list.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.0.version()
    }

    /// The devices of the list.
    #[must_use]
    pub(crate) const fn devices_crypto(&self) -> &DeviceSet {
        self.0.devices()
    }

    /// The devices of the list.
    #[must_use]
    pub fn devices(&self) -> SdkDeviceSet {
        SdkDeviceSet::from_crypto(self.0.devices().clone())
    }

    /// The witness as this crate holds it, for a test that makes a list below the SDK.
    #[cfg(test)]
    pub(crate) const fn from_core(list: CoreVerifiedOwnList) -> Self {
        Self(list)
    }

    /// The witness as the lower crates hold it, borrowed.
    pub(crate) const fn as_core(&self) -> &CoreVerifiedOwnList {
        &self.0
    }
}

#[cfg(test)]
mod tests;
