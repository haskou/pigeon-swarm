// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants that leave with a device-bound message (ADR 0021 section
//! 2.5).
//!
//! A grant of this device's own mailbox goes inside the payload envelope of a
//! message, beside its text or alone, and only through the one send path of the
//! profile (`device_send.rs`), so it rides only on a `0x02` send-ready session
//! (rule R4) and its bytes are written only into a `SecretPayload`. The send
//! gate, in order: the session is `0x02`; the device is the active holder of
//! its id in the peer's held `DeviceList` (`commit.rs`, `ensure_holder`); the
//! peer is an accepted correspondent; the named network is listed by the peer's
//! verified `IdentityDoc` and this device has a mailbox there (row W10,
//! `Profile::seal_refusal` in `gate.rs`). When a step refuses, a text goes
//! without a grant and a grant-only message is refused with
//! [`SdkError::GrantNotSent`], with nothing sealed. No record of a sent grant
//! exists, so a later grant is never skipped.

use std::sync::Arc;

use pigeon_core::{
    grants::gate::GrantRefusal as CoreGrantRefusal,
    outbound::OutboundConversation,
    payload::{OutgoingPayload, SizeClass},
};
use pigeon_crypto::{
    account::AccountId, clock::Clock, identity_records::device_list::RemoteDevice,
    write_grant::WriteGrant,
};
use pigeon_proto::identity_records::NetworkId;

use crate::profile::{
    Profile, devices::own_records::PublishedRecords, directory::stored_contacts::ReadContact,
};
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::{GrantRefusal, SdkError},
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    mailbox_vault::{OwnMailboxGrant as _, load_own_mailbox_or_fault},
    port::DirectoryNode,
    size_class::SizeClass as SdkSizeClass,
};

/// What one send puts in its payload envelope, as the caller asked: a text or
/// nothing (a grant-only message), the network whose mailbox grant may go
/// with it, and the size class of the blob.
pub(in crate::profile) struct SendContent<'a> {
    text: Option<&'a [u8]>,
    network: &'a NetworkId,
    class: SizeClass,
}

impl<'a> SendContent<'a> {
    /// A message of `text`, with a grant of the mailbox in `network` when the
    /// send gate lets one go.
    pub(in crate::profile) const fn text(
        text: &'a [u8],
        network: &'a NetworkId,
        class: SizeClass,
    ) -> Self {
        Self {
            text: Some(text),
            network,
            class,
        }
    }

    /// A grant-only control message for the mailbox in `network`.
    pub(in crate::profile) const fn grant_only(network: &'a NetworkId, class: SizeClass) -> Self {
        Self {
            text: None,
            network,
            class,
        }
    }
}

impl Profile {
    /// Seals a grant-only control message for device `device_id` of `peer` (ADR
    /// 0021 section 2.5, way 2) through the one send path, so rule R4 and the
    /// send gate apply; the session does not move when no grant may go.
    ///
    /// # Errors
    /// `GrantNotSent` (nothing sealed), those of the seal.
    #[expect(
        clippy::too_many_arguments,
        reason = "the send path's arguments and the grant's network and class"
    )]
    pub async fn seal_grant_only_for_device<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        device_id: SdkDeviceId,
        network: &SdkNetworkId,
        class: SdkSizeClass,
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        let (device_id, network, class) =
            (device_id.to_crypto(), network.as_proto(), class.to_core());
        if let Err(refusal) = self.held_contact_grant_refusal(peer, network)? {
            return Err(SdkError::GrantNotSent(GrantRefusal::from_core(refusal)));
        }
        self.seal_content_for_device(
            account,
            directory,
            (peer, device_id),
            &SendContent::grant_only(network, class),
            clock,
        )
        .await
    }

    /// The user accepted the request of `peer` (ADR 0021 section 2.5): makes it
    /// an accepted correspondent, then seals a grant-only message of this
    /// device's mailbox in `network` for each **active** device of the held
    /// list; none is delivered here.
    ///
    /// # Errors
    /// `Store`, `PeerRecord`; one failed device does not stop the others.
    pub async fn accept_correspondent<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        network: &SdkNetworkId,
        class: SdkSizeClass,
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<(SdkDeviceId, Result<Vec<u8>, SdkError>)>, SdkError> {
        self.add_correspondent(peer)?;
        let Some(read) = self.read_contact(peer)? else {
            return Ok(Vec::new());
        };
        let mut sealed = Vec::new();
        for (device_id, _key) in read.contact.device_list().devices().active() {
            let blob = self
                .seal_grant_only_for_device(
                    account,
                    directory,
                    peer,
                    SdkDeviceId::from_crypto(device_id),
                    network,
                    class,
                    Arc::clone(&clock),
                )
                .await;
            sealed.push((SdkDeviceId::from_crypto(device_id), blob));
        }
        Ok(sealed)
    }

    /// Seals `content` on `conversation` for `device`, whose holder of the id
    /// in `basis` was checked: the payload carries a grant of the own mailbox
    /// when the send gate lets one go. Errors: `GrantNotSent` (nothing sealed),
    /// `Store`, `Core`.
    pub(in crate::profile) fn seal_content(
        &self,
        conversation: &mut OutboundConversation,
        content: &SendContent<'_>,
        own_records: &PublishedRecords,
        (basis, device): (&ReadContact, &RemoteDevice),
    ) -> Result<Vec<u8>, SdkError> {
        let offer = self.grant_offer(device.account_id(), basis, content.network)?;
        let payload = match (content.text, &offer) {
            (Some(text), Ok(grant)) => OutgoingPayload::text(text).with_grant(grant),
            (Some(text), Err(_)) => OutgoingPayload::text(text),
            (None, Ok(grant)) => OutgoingPayload::grant_only(grant),
            (None, Err(refusal)) => {
                return Err(SdkError::GrantNotSent(GrantRefusal::from_core(*refusal)));
            }
        };
        self.permitted_signer()?.seal_from_device(
            conversation,
            &payload,
            content.class,
            own_records,
        )
    }

    /// The grant of this device's mailbox in `network` for `peer`, whose
    /// contact is `basis`, or why none may go: steps 3 and 4 of the send gate
    /// (module documentation). The checks run before the key is opened, so a
    /// refused grant opens no key. The refusal is the gate's alone: a mailbox
    /// that the gate saw and the load does not find is an error, not a refusal.
    fn grant_offer(
        &self,
        peer: &AccountId,
        basis: &ReadContact,
        network: &NetworkId,
    ) -> Result<Result<WriteGrant, CoreGrantRefusal>, SdkError> {
        if let Err(refusal) = self.seal_refusal(peer, basis.contact.identity_doc(), network)? {
            return Ok(Err(refusal));
        }
        // The gate saw an own mailbox in `network`, so the record is there; a
        // record that is gone since is a local fault, never a second reason a
        // grant may not go: the gate is the one place of row W10.
        Ok(Ok(load_own_mailbox_or_fault(self, network)?.write_grant()))
    }
}
