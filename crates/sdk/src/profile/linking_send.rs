// SPDX-License-Identifier: AGPL-3.0-only
//! The send of a confirmed linking offer from an open profile (spec section
//! 3.2, step 2; ADR 0025 sections 2.7 and 2.8.2, E9): the one entry a front end
//! calls to send its account, so that it holds no grant, key or seed.
//!
//! [`Profile::send_linking`] builds the parts that
//! [`ExistingDevice::send`](crate::linking::ExistingDevice::send) takes and
//! runs that send on the profile's one linking state ([`Profile::linking`]):
//! the [`OwnDevice`] (the account from the kept seed and its published records,
//! handed out only while settled; ADR 0025 A9; the device key stays in the
//! profile and signs only at the seal), the own
//! write grant of every mailbox this device holds, one per network (spec
//! section 3.8.7; those of a network the `IdentityDoc` does not list are
//! dropped), and every grant the account received, as the sealed rows of the
//! store: the send opens one at a time as the payload is written (ADR 0025
//! section 2.8.6). The password gate stays: the
//! caller passes the [`UserAuthorization`] by value and the send spends it
//! before it checks anything else. The refusals of a removed or standby device
//! are the send's own.

use pigeon_crypto::error::CryptoError;
use pigeon_store::own_mailboxes;

use super::{Profile, UserAuthorization};
use crate::{
    error::{SdkError, StoreCause},
    linking::{
        CarriedGrant, ConfirmedOffer, GrantSender, OwnDevice, OwnProfilePart, ProvisioningReceipt,
        SendError,
    },
    mailbox_vault::{OwnMailboxGrant as _, load_own_mailbox_or_fault},
    port::LinkingNode,
};

impl Profile {
    /// Sends the account to the new device of `offer` (E9) with everything the
    /// provisioning carries (module documentation). `authorization` is the
    /// password confirmation of spec section 3.2, spent on every path.
    ///
    /// # Errors
    /// `SendError::OwnProfileUnreadable`, `SendError::NoMailboxNode` (this open reads no
    /// mailbox node: the inbox was not opened), `ExistingDevice::send`'s; nothing is sent.
    pub async fn send_linking<N: LinkingNode>(
        &self,
        offer: ConfirmedOffer<N>,
        authorization: UserAuthorization,
    ) -> Result<ProvisioningReceipt, SendError> {
        let account = self
            .device_account()
            .map_err(|_| device_unreadable(SdkError::SeedUnreadable))?;
        let records = self
            .published_records_crypto(self.account_id())
            .map_err(device_unreadable)?
            .ok_or_else(|| device_unreadable(SdkError::OwnRecordsNotPublished))?;
        let (identity_doc, device_list) =
            records.records_to_hand_out().map_err(device_unreadable)?;
        let own = OwnDevice {
            account: &account,
            identity_doc,
            device_list,
            verified_device_list: records.device_list_crypto(),
        };
        let mut grants = self.own_write_grants(self.own_grant_sender()?)?;
        grants.extend(
            self.received_grants()
                .map_err(|_| SendError::unreadable(OwnProfilePart::ReceivedGrants, None))?,
        );
        let mut linking = self.linking().lock().await;
        // The send holds the node connection and the sealed provisioning
        // across its awaits; boxed, this future carries a pointer to them.
        Box::pin(linking.send(offer, authorization, self, &own, grants)).await
    }

    /// The sender address of this device's own grants in the payload (ADR 0025
    /// section 2.8.2: the existing device's own write grants are entries whose
    /// sender is itself): the account id the profile derived at open and the
    /// `pigeon-crypto` hash of this device's canonical public key, never read
    /// back from stored text.
    ///
    /// # Errors
    /// [`CryptoError`] if the device key cannot be derived, which an honest key
    /// never causes.
    pub(crate) fn own_grant_sender(&self) -> Result<GrantSender, CryptoError> {
        Ok(GrantSender::of_crypto_key(
            self.account_id(),
            &self.signer.public_key()?,
        ))
    }

    /// The write grant of each mailbox this device holds, one per network,
    /// with this device as its sender (spec section 3.8.7: the existing
    /// device's own grants are entries whose sender is itself).
    fn own_write_grants(&self, sender: GrantSender) -> Result<Vec<CarriedGrant>, SendError> {
        let networks = own_mailboxes::networks(&self.database)
            .map_err(|error| device_unreadable(SdkError::Store(StoreCause(error))))?;
        let mut grants = Vec::with_capacity(networks.len());
        for network in networks {
            // The store named this network a moment ago, so a record that is
            // gone at load is a local fault, never a mailbox to leave out.
            let mailbox = load_own_mailbox_or_fault(self, &network)
                .map_err(|error| device_unreadable(SdkError::Store(StoreCause(error))))?;
            // A mailbox that names no node cannot be carried: the new device could not
            // reach it, and the grants it hands on name it.
            let node = self
                .own_grant_node(&mailbox)
                .map_err(device_unreadable)?
                .ok_or(SendError::NoMailboxNode)?;
            grants.push(CarriedGrant::new(sender, mailbox.write_grant(node)));
        }
        Ok(grants)
    }
}

/// The send error of a part of the provisioning this profile cannot give.
fn device_unreadable(error: SdkError) -> SendError {
    SendError::unreadable(OwnProfilePart::Device, Some(error))
}

#[cfg(test)]
mod tests;
