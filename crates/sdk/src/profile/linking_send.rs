// SPDX-License-Identifier: AGPL-3.0-only
//! The send of a confirmed linking offer from an open profile (spec section
//! 3.2, step 2; ADR 0025 sections 2.7 and 2.8.2, E9): the one entry a front
//! end calls to send its account, so that it holds no grant, key or seed.
//!
//! [`ExistingDevice::send`](crate::linking::ExistingDevice::send) takes the
//! parts of a provisioning as arguments. [`Profile::send_linking`] builds them
//! from this profile and runs that send on the profile's one linking state
//! ([`Profile::linking`]):
//!
//! - the [`OwnDevice`]: the account of this device from the seed the profile
//!   keeps ([`Profile::device_account`]), its device key, and the records it
//!   published, handed out only while they are settled (ADR 0025 A9);
//! - the own write grant of every mailbox this device holds, one per network,
//!   whose sender is this device ([`OwnDevice::grant_sender`]; spec section
//!   3.8.7); the send drops those of a network the `IdentityDoc` does not list;
//! - every grant the account received ([`Profile::received_grants`]).
//!
//! The password gate stays where it is: the caller passes the
//! [`UserAuthorization`] of [`Profile::authorize`] by value, and the send
//! spends it before it checks or sends anything else. The refusals of a removed
//! or standby device are the send's own, so this entry adds no rule.

use pigeon_crypto::write_grant::WriteGrant;
use pigeon_store::{
    error::{MailboxError, StoreError},
    own_mailboxes,
};

use super::{Profile, UserAuthorization};
use crate::{
    error::SdkError,
    linking::{CarriedGrant, ConfirmedOffer, LinkingError, OwnDevice, ProvisioningReceipt},
    mailbox_vault,
    port::LinkingNode,
};

impl Profile {
    /// Sends the account to the new device of `offer` (E9) with everything the
    /// provisioning carries read from this profile: the account, the device
    /// key and the published records of this device, its own write grants and
    /// the grants the account received (see the module documentation).
    ///
    /// `authorization` is the password confirmation of spec section 3.2 ("Send
    /// your account to this device?"), made by [`Profile::authorize`] after the
    /// user's yes to the check code; it is spent on every path.
    ///
    /// # Errors
    ///
    /// [`LinkingError::OwnDeviceUnreadable`] when the seed does not open, the
    /// profile published no records, its kept list is not settled, or its own
    /// mailboxes cannot be read; [`LinkingError::ReceivedGrantsUnreadable`];
    /// then the errors of `ExistingDevice::send`, the authorization first.
    /// Nothing is sent on any of them.
    pub async fn send_linking<N: LinkingNode>(
        &self,
        offer: ConfirmedOffer<N>,
        authorization: UserAuthorization,
    ) -> Result<ProvisioningReceipt, LinkingError> {
        let account = self
            .device_account()
            .map_err(|_| own_device_unreadable(SdkError::SeedUnreadable))?;
        let records = self
            .published_records(self.account_id())
            .map_err(own_device_unreadable)?
            .ok_or_else(|| own_device_unreadable(SdkError::OwnRecordsNotPublished))?;
        let (identity_doc, device_list) = records
            .records_to_hand_out()
            .map_err(own_device_unreadable)?;
        let own = OwnDevice {
            account: &account,
            device_key: self.device().auth_key(),
            identity_doc,
            device_list,
            verified_device_list: records.device_list(),
        };
        let mut grants = self.own_write_grants(&own)?;
        grants.extend(
            self.received_grants()
                .map_err(|_| LinkingError::ReceivedGrantsUnreadable)?,
        );
        let mut linking = self.linking().lock().await;
        // The send holds the node connection and the sealed provisioning
        // across its awaits; boxed, this future carries a pointer to them.
        Box::pin(linking.send(offer, authorization, self, &own, grants)).await
    }

    /// The write grant of each mailbox this device holds, one per network,
    /// with this device as its sender (spec section 3.8.7: the existing
    /// device's own grants are entries whose sender is itself).
    fn own_write_grants(&self, own: &OwnDevice<'_>) -> Result<Vec<CarriedGrant>, LinkingError> {
        let sender = own.grant_sender()?;
        let networks = own_mailboxes::networks(&self.database)
            .map_err(|error| own_device_unreadable(SdkError::Store(error)))?;
        let mut grants = Vec::with_capacity(networks.len());
        for network in networks {
            // The store named this network a moment ago, so a record that is
            // gone at load is a local fault (another handle removed it), never
            // a mailbox to leave out silently.
            let mailbox = mailbox_vault::load_mailbox(&self.database, &self.root_key, &network)
                .and_then(|loaded| {
                    loaded.ok_or(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
                })
                .map_err(|error| own_device_unreadable(SdkError::Store(error)))?;
            grants.push(CarriedGrant::new(
                sender,
                WriteGrant::new(
                    network,
                    mailbox.mailbox_id(),
                    mailbox.write_key(),
                    mailbox.registration_version(),
                ),
            ));
        }
        Ok(grants)
    }
}

/// The linking error of a part of the provisioning this profile cannot give.
fn own_device_unreadable(error: SdkError) -> LinkingError {
    LinkingError::OwnDeviceUnreadable(Box::new(error))
}
