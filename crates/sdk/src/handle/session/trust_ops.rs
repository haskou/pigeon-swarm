// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that read and write the trust of a contact: each calls the one method of the
//! [`Profile`](crate::Profile) it stands for, with the account of this device, which never leaves
//! the thread. None asks a node, so none can be cut short.

use super::Session;
use crate::{
    ContactTrust, SafetyNumber,
    device_account::DeviceAccount,
    error::{SdkError, TrustError},
    handle::{TypedSafetyNumber, command::Reply, wire::Slot},
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// The account of this device, unsealed for one command: as the messenger opens it.
    fn device_account(&self) -> Result<DeviceAccount, TrustError> {
        self.profile
            .device_account()
            .map_err(|_| TrustError::Sdk(SdkError::SeedUnreadable))
    }

    pub(super) fn contact_trust(&mut self, peer: Slot<AccountId>, reply: Reply<ContactTrust>) {
        reply.send_sdk(self.profile.contact_trust(&peer.into_inner()));
    }

    pub(super) fn safety_number(&mut self, peer: Slot<AccountId>, reply: Reply<SafetyNumber>) {
        let number = self
            .device_account()
            .and_then(|own| self.profile.contact_safety_number(&own, &peer.into_inner()));
        reply.send_trust(number);
    }

    pub(super) fn verify(
        &mut self,
        peer: Slot<AccountId>,
        typed: Slot<TypedSafetyNumber>,
        reply: Reply<()>,
    ) {
        let (peer, typed) = (peer.into_inner(), typed.into_inner());
        let verified = self
            .device_account()
            .and_then(|own| self.profile.verify_contact(&own, &peer, typed.as_str()));
        reply.send_trust(verified);
    }

    pub(super) fn reconfirm(
        &mut self,
        peer: Slot<AccountId>,
        typed: Slot<TypedSafetyNumber>,
        reply: Reply<()>,
    ) {
        let (peer, typed) = (peer.into_inner(), typed.into_inner());
        let reconfirmed = self
            .device_account()
            .and_then(|own| self.profile.reconfirm_contact(&own, &peer, typed.as_str()));
        reply.send_trust(reconfirmed);
    }
}
