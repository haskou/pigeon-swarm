// SPDX-License-Identifier: AGPL-3.0-only
//! The local name of an own device: a label that only this profile keeps, so the user tells his
//! devices apart without their fingerprints (ADR 0028 section 2.9, "Local names").
//!
//! The rule of the text and the row are `pigeon_store::local_names`. The name stands under the whole
//! device key, never under the device id, and only a key that has a row in
//! [`Profile::own_device_rows`] takes one. Nothing here signs, publishes or sends a name.

use pigeon_crypto::device_auth::DeviceAuthPublicKey as CryptoDeviceAuthPublicKey;
use pigeon_store::{
    database::Transaction,
    error::StoreError,
    local_names::{self, LocalName},
};

use super::Profile;
use crate::{error::SdkError, identifiers::DeviceAuthPublicKey, own_devices::OwnDeviceRow};

impl Profile {
    /// Gives the own device of `key` the name `name`, replacing the one it had.
    ///
    /// # Errors
    /// [`SdkError::UnknownOwnDevice`] for a key that the own list does not show; the errors of
    /// [`Profile::own_device_rows`] and a store failure. Nothing is written then.
    pub(crate) fn set_own_device_local_name(
        &self,
        key: &DeviceAuthPublicKey,
        name: &LocalName,
    ) -> Result<(), SdkError> {
        self.change_own_device_name(key, |transaction, key| {
            local_names::set_device_in(transaction, key, name)
        })
    }

    /// Removes the local name of the own device of `key`; a device with no name stays as it is.
    ///
    /// # Errors
    /// As [`Profile::set_own_device_local_name`].
    pub(crate) fn clear_own_device_local_name(
        &self,
        key: &DeviceAuthPublicKey,
    ) -> Result<(), SdkError> {
        self.change_own_device_name(key, local_names::clear_device_in)
    }

    /// Runs `change` for a `key` that the own list shows, and drops the names of the keys that it
    /// shows no longer in the same transaction. The list cannot change in between: this profile is
    /// the one writer of its file.
    fn change_own_device_name(
        &self,
        key: &DeviceAuthPublicKey,
        change: impl FnOnce(&Transaction<'_>, &CryptoDeviceAuthPublicKey) -> Result<(), StoreError>,
    ) -> Result<(), SdkError> {
        let rows = self.unnamed_own_device_rows()?;
        let listed: Vec<_> = rows.iter().map(|row| row.key().to_crypto()).collect();
        let key = key.as_crypto();
        if !listed.contains(key) {
            return Err(SdkError::UnknownOwnDevice);
        }
        self.transact_with::<_, StoreError>(|transaction| {
            change(transaction, key)?;
            local_names::drop_unlisted_devices_in(transaction, &listed)
        })?;
        Ok(())
    }

    /// `rows` with the name of each device. A stored name that does not read back leaves its row
    /// with none, and a set or a clear replaces it.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database.
    pub(crate) fn with_local_names(
        &self,
        rows: Vec<OwnDeviceRow>,
    ) -> Result<Vec<OwnDeviceRow>, SdkError> {
        rows.into_iter()
            .map(|row| {
                let read = local_names::load_device(&self.database, row.key().as_crypto());
                Ok(row.named(local_names::shown(read)?))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
