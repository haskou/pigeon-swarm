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

use pigeon_crypto::write_grant::WriteGrant;
use pigeon_store::received_grants::{self, SenderDeviceAddress};

use super::{Profile, ProfileError};
use crate::linking::GrantSender;

impl Profile {
    /// Stores `grants`, received from the device named by `sender`, under the
    /// store rules of ADR 0021 section 2.5 (a first grant is stored, a higher
    /// registration version replaces, a lower or identical one is ignored).
    ///
    /// The caller has already checked the networks of the grants (A8) and that
    /// the `DeviceList` which lists `sender`'s key is published. A failure
    /// leaves the grants stored before it in place; storing the same list
    /// again is harmless.
    ///
    /// # Errors
    /// [`ProfileError::Store`]: `SenderAddressInvalid`, a conflict with a held
    /// grant (`ReceivedGrantMailboxChanged`, `ReceivedGrantConflict`),
    /// `ReceivedGrantChanged`, a key that cannot be sealed, `Sqlite`.
    pub(crate) fn store_linked_device_grants(
        &self,
        sender: &GrantSender,
        grants: &[WriteGrant],
    ) -> Result<(), ProfileError> {
        let address = SenderDeviceAddress::parse(&sender.to_address())?;
        for grant in grants {
            received_grants::store(&self.database, &self.root_key, &address, grant)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
