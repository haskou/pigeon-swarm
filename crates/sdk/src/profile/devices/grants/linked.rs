// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants of a device that was just linked (ADR 0025 section 2.8.4,
//! A9; ADR 0021 section 2.5). The new device's reply carries the grants of its
//! own new mailboxes; the existing device keeps them as grants received from
//! the new device, under that device's sender address, so it can write to those
//! mailboxes. They are stored **after** the `DeviceList` that lists the key was
//! published, never before ([`crate::linking::ExistingDevice::apply_reply`]).

use pigeon_crypto::{device_auth::DeviceAuthPublicKey, write_grant::ReceivedWriteGrant};
use pigeon_store::{error::StoreError, offered_keys, received_grants};

use crate::linking::GrantSender;
use crate::profile::directory::address::carried_sender_address;
use crate::profile::{Profile, ProfileError};

impl Profile {
    /// Stores `grants` received from `sender` under the store rules of ADR 0021
    /// section 2.5 and in the same transaction removes `device_key` from the
    /// offered keys (ADR 0025 A9): the key is listed and its grants stored, or
    /// neither. If both fail the key stays recorded and the next own list
    /// revokes it: fail closed (R12). Errors: `ProfileError::Store`.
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
