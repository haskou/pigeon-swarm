// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants the account received, listed for the provisioning of a new
//! device (ADR 0025 sections 2.7 and 2.8.2; ADR 0021 section 2.5, "Received
//! grants are account-wide").
//!
//! The store keeps one sealed record per (sender device, network)
//! ([`pigeon_store::received_grants`]). [`Profile::received_grants`] opens
//! them under the profile's root key and returns them as
//! [`CarriedGrant`]s, the entries the linking writer sends
//! ([`crate::linking::ExistingDevice::send`]).

use pigeon_store::received_grants::{self, ReceivedGrant, SenderDeviceAddress};

use crate::linking::CarriedGrant;
use crate::profile::directory::address::grant_sender_of;
use crate::profile::{Profile, ProfileError};

impl Profile {
    /// Every write grant this account received, each with the device that sent
    /// it, in the order of the store (by sender, then network). The linking
    /// writer orders and splits them (`plan_grants`), so the order here is not
    /// the order of the payload.
    ///
    /// Each [`CarriedGrant`] holds a private write key and wipes it on drop;
    /// the list is made to be handed to the provisioning writer and dropped,
    /// not kept. The key is opened from its sealed record once and moves into
    /// its entry (`ReceivedGrant::into_write_grant`), so each key is held once:
    /// no copy of a key lives beside the list.
    ///
    /// A record that is not exactly what the store writes fails the whole
    /// listing: a grant left out silently would leave the new device unable to
    /// write to a mailbox with nothing to tell the user why.
    ///
    /// # Errors
    /// [`ProfileError::Store`]: `ReceivedGrantMalformed` for a record or name
    /// that is not a grant, `MailboxKeyDoesNotOpen` for a sealed key that does
    /// not open, `Sqlite`.
    pub fn received_grants(&self) -> Result<Vec<CarriedGrant>, ProfileError> {
        let held = received_grants::held(&self.database)?;
        let mut listed = Vec::with_capacity(held.len());
        for (sender, network) in &held {
            // A record read as held and gone at load can only have been
            // removed on purpose (own-device sync): it is no grant any more.
            let Some(grant) =
                received_grants::load(&self.database, &self.root_key, sender, network)?
            else {
                continue;
            };
            listed.push(carried(sender, grant));
        }
        Ok(listed)
    }
}

/// The entry of the payload for a grant read from the store; the grant's key
/// moves into the entry. The sender is the typed parts of the stored address
/// (the store checked the name when it read it), so nothing is parsed again.
fn carried(sender: &SenderDeviceAddress, held: ReceivedGrant) -> CarriedGrant {
    CarriedGrant::received(grant_sender_of(sender), held.into_write_grant())
}

#[cfg(test)]
mod tests;
