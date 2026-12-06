// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: a small file around one public call.
//!
//! The write grants the account received, listed for the provisioning of a new
//! device (ADR 0025 sections 2.7 and 2.8.2; ADR 0021 section 2.5, "Received
//! grants are account-wide"). The store keeps one sealed record per (sender
//! device, network); [`Profile::received_grants`] opens them under the root
//! key.

use pigeon_store::received_grants::{self, ReceivedGrant, SenderDeviceAddress};

use crate::linking::CarriedGrant;
use crate::profile::directory::address::grant_sender_of;
use crate::profile::{Profile, ProfileError};

impl Profile {
    /// Every write grant this account received, with its sender, in store
    /// order. Each [`CarriedGrant`] holds a private write key, wiped on drop. A
    /// malformed record fails the whole listing: no grant is left out silently.
    ///
    /// # Errors
    /// `ProfileError::Store` for a malformed record or a sealed key that does
    /// not open.
    pub(crate) fn received_grants(&self) -> Result<Vec<CarriedGrant>, ProfileError> {
        let opened = self.opened_grants()?;
        Ok(opened
            .into_iter()
            .map(|(sender, grant)| carried(&sender, grant))
            .collect())
    }

    /// The same records as the store holds them.
    fn opened_grants(&self) -> Result<Vec<(SenderDeviceAddress, ReceivedGrant)>, ProfileError> {
        let held = received_grants::held(&self.database)?;
        let mut opened = Vec::with_capacity(held.len());
        for (sender, network) in held {
            // A record read as held and gone at load can only have been
            // removed on purpose (own-device sync): it is no grant any more.
            if let Some(grant) = self
                .vault
                .received_grant(&self.database, &sender, &network)?
            {
                opened.push((sender, grant));
            }
        }
        Ok(opened)
    }

    /// Every received grant with the stored address of its sender, for the
    /// integration tests (ADR 0004 section 9).
    ///
    /// # Errors
    /// As [`Profile::received_grants`].
    #[cfg(feature = "test-support")]
    pub fn received_grants_for_test(
        &self,
    ) -> Result<
        Vec<(
            SenderDeviceAddress,
            pigeon_crypto::write_grant::ReceivedWriteGrant,
        )>,
        ProfileError,
    > {
        let opened = self.opened_grants()?;
        Ok(opened
            .into_iter()
            .map(|(sender, grant)| (sender, grant.into_write_grant()))
            .collect())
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
