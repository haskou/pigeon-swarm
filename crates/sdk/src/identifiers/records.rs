// SPDX-License-Identifier: AGPL-3.0-only
//! The records that verified, as a client reads them: an `IdentityDoc`, a
//! `DeviceList` and its devices (spec sections 3.1 and 3.2).
//!
//! None has a public constructor and none converts to or from the lower value
//! through a public trait: only the profile and the linking make one, from
//! bytes that verified under the rules of the lower crate, so a client cannot
//! name a record that did not verify. The `pub(crate)` `from_crypto` and
//! `as_crypto` functions are the only way across.

use std::fmt;

use pigeon_crypto::identity_records::{
    device_list::{
        DeviceSet as CryptoDeviceSet, RemoteDevice as CryptoRemoteDevice,
        VerifiedDeviceList as CryptoVerifiedDeviceList,
    },
    identity_doc::VerifiedIdentityDoc as CryptoVerifiedIdentityDoc,
};

use super::{AccountId, AccountKeys, DeviceAuthPublicKey, DeviceId, NetworkId};

/// The `IdentityDoc` of an account that verified: its keys, its version and its
/// networks. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedIdentityDoc {
    doc: CryptoVerifiedIdentityDoc,
    keys: AccountKeys,
}

impl VerifiedIdentityDoc {
    /// The keys of the account, as the doc gave them.
    #[must_use]
    pub const fn keys(&self) -> &AccountKeys {
        &self.keys
    }

    /// The version of the doc.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.doc.version()
    }

    /// The networks the account lists, in the order of the doc.
    #[must_use]
    pub fn network_ids(&self) -> Vec<NetworkId> {
        self.doc
            .network_ids()
            .iter()
            .cloned()
            .map(NetworkId::from_proto)
            .collect()
    }

    /// The doc as this crate holds it.
    pub(crate) fn from_crypto(doc: CryptoVerifiedIdentityDoc) -> Self {
        let keys = AccountKeys::from_crypto(doc.keys().clone());
        Self { doc, keys }
    }

    /// The doc as the lower crates hold it, borrowed.
    pub(crate) const fn as_crypto(&self) -> &CryptoVerifiedIdentityDoc {
        &self.doc
    }
}

impl fmt::Debug for VerifiedIdentityDoc {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.doc, formatter)
    }
}

/// A device that a verified `DeviceList` shows as the active holder of its id.
/// Public data.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RemoteDevice(CryptoRemoteDevice);

impl RemoteDevice {
    /// The account.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::from_crypto(*self.0.account_id())
    }

    /// The device id.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        DeviceId::from_crypto(self.0.device_id())
    }

    /// The device authentication key.
    #[must_use]
    pub const fn key(&self) -> DeviceAuthPublicKey {
        DeviceAuthPublicKey::from_crypto(*self.0.key())
    }

    /// The device as this crate holds it.
    pub(crate) const fn from_crypto(device: CryptoRemoteDevice) -> Self {
        Self(device)
    }

    /// The device as the lower crates hold it, borrowed.
    #[cfg(test)]
    pub(crate) const fn as_crypto(&self) -> &CryptoRemoteDevice {
        &self.0
    }
}

impl fmt::Debug for RemoteDevice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

/// The devices of a `DeviceList` with their states, read-only. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceSet(CryptoDeviceSet);

impl DeviceSet {
    /// The key that holds `device_id` as an active device, if any.
    #[must_use]
    pub fn active_key(&self, device_id: DeviceId) -> Option<DeviceAuthPublicKey> {
        self.0
            .active_key(device_id.to_crypto())
            .map(DeviceAuthPublicKey::from_crypto)
    }

    /// The active devices, ascending by id.
    #[must_use]
    pub fn active(&self) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
        self.0
            .active()
            .into_iter()
            .map(|(id, key)| {
                (
                    DeviceId::from_crypto(id),
                    DeviceAuthPublicKey::from_crypto(key),
                )
            })
            .collect()
    }

    /// The revoked keys.
    #[must_use]
    pub fn revoked(&self) -> Vec<DeviceAuthPublicKey> {
        self.0
            .revoked()
            .into_iter()
            .map(DeviceAuthPublicKey::from_crypto)
            .collect()
    }

    /// The set as this crate holds it.
    pub(crate) const fn from_crypto(set: CryptoDeviceSet) -> Self {
        Self(set)
    }

    /// The set as the lower crates hold it, borrowed.
    #[cfg(test)]
    pub(crate) const fn as_crypto(&self) -> &CryptoDeviceSet {
        &self.0
    }
}

impl fmt::Debug for DeviceSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

/// The `DeviceList` of an account that verified under its keys. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedDeviceList(CryptoVerifiedDeviceList);

impl VerifiedDeviceList {
    /// The account the list belongs to.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::from_crypto(*self.0.account_id())
    }

    /// The version of the list.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.0.version()
    }

    /// The devices of the list.
    #[must_use]
    pub fn devices(&self) -> DeviceSet {
        DeviceSet::from_crypto(self.0.devices().clone())
    }

    /// The device that holds `device_id` as an active device, if any.
    #[must_use]
    pub fn active_device(&self, device_id: DeviceId) -> Option<RemoteDevice> {
        self.0
            .active_device(device_id.to_crypto())
            .map(RemoteDevice::from_crypto)
    }

    /// The list as this crate holds it.
    pub(crate) const fn from_crypto(list: CryptoVerifiedDeviceList) -> Self {
        Self(list)
    }

    /// The list as the lower crates hold it, borrowed.
    #[cfg(test)]
    pub(crate) const fn as_crypto(&self) -> &CryptoVerifiedDeviceList {
        &self.0
    }
}

impl fmt::Debug for VerifiedDeviceList {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
mod tests;
