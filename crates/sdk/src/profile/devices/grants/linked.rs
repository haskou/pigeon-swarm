// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants of a device that was just linked (ADR 0025 section 2.8.4,
//! A9; ADR 0021 section 2.5).
//!
//! The new device's reply carries the write grants of its own new mailboxes.
//! The existing device keeps them as the grants it received from the new
//! device, under the sender address of that device (this account and the
//! hash of the new device's permanent key), so it can write to those
//! mailboxes. They are stored **after** the `DeviceList` that lists the key was
//! published, never before ([`crate::linking::ExistingDevice::apply_reply`]).

use pigeon_crypto::{device_auth::DeviceAuthPublicKey, write_grant::ReceivedWriteGrant};
use pigeon_store::{error::StoreError, offered_keys, received_grants};

use crate::linking::GrantSender;
use crate::profile::directory::address::carried_sender_address;
use crate::profile::{Profile, ProfileError};

impl Profile {
    /// Stores `grants`, received from the device named by `sender`, under the
    /// store rules of ADR 0021 section 2.5 (a first grant is stored, a higher
    /// registration version replaces, a lower or identical one is ignored), and
    /// in the same transaction removes `device_key`, the key the linking
    /// offered, from the offered keys (ADR 0025 A9, "The record of K"): the key
    /// is listed and its grants are stored, or neither change is made.
    ///
    /// The caller has already checked the networks of the grants (A8) and that
    /// the `DeviceList` which lists `sender`'s key is published. When the
    /// transaction fails no grant is stored, and the key is removed from the
    /// offered keys on its own, since the device is listed and linked (A9,
    /// `GrantsNotStored`); if that removal fails too, the key stays recorded
    /// and the next own list revokes a device that was linked: fail closed,
    /// the user links it again (R12). Storing the same list again is harmless.
    ///
    /// # Errors
    /// [`ProfileError::Store`]: a conflict with a held grant
    /// (`ReceivedGrantMailboxChanged`, `ReceivedGrantConflict`),
    /// `ReceivedGrantChanged`, a key that cannot be sealed, `Sqlite`,
    /// `OfferedKeysMalformed`, `OfferedKeysChanged`.
    pub(crate) fn store_linked_device_grants(
        &self,
        sender: &GrantSender,
        grants: &[ReceivedWriteGrant],
        device_key: &DeviceAuthPublicKey,
    ) -> Result<(), ProfileError> {
        let address = carried_sender_address(sender);
        let offered = offered_keys::load(&self.database)?;
        let settled = offered.as_ref().filter(|keys| keys.contains(device_key));
        let stored = self.database.transaction::<_, StoreError>(|transaction| {
            for grant in grants {
                received_grants::store_in(transaction, &self.root_key, &address, grant)?;
            }
            if let Some(keys) = settled {
                offered_keys::replace_in(transaction, Some(keys), &keys.without(device_key))?;
            }
            Ok(())
        });
        if let Err(error) = stored {
            // The device is listed, so the key is settled whatever happened to
            // the grants. A failure here leaves the key recorded, which fails
            // closed (a later list revokes it); the error to report is the
            // one of the grants.
            let _ = self.forget_offered_key(device_key);
            return Err(error.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
