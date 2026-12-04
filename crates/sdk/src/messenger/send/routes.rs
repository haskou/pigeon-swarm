// SPDX-License-Identifier: AGPL-3.0-only
//! The route of the message for one device of the recipient: a `Put` into the mailbox it granted
//! (with the recovery of a `DENIED`), or its intro queue through the intro nodes of the card
//! (module documentation of [`super`], step 3).
//!
//! The grant-only messages of the rotation take the same route with a blob the rotation sealed
//! already ([`Messenger::deliver_sealed_grant`]): a `Put` with the grant held for the device, and
//! the intro queue, sealed again at the intro size, when there is none or the node answers
//! `DENIED`. That route has no receiver to read the own mailbox with, so its `DENIED` skips the
//! read and goes to the intro queue at once, as the fan-out of a linked device does (`fanout.rs`).
//!
//! A device is [`DeviceUnreachable`] only after an intro node answered with a refusal; an intro
//! route on which no node answered is a retryable [`Delivery::Failed`] with the failure of the last
//! node.

use std::sync::Arc;

use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::DirectoryError,
    identity_records::device_list::RemoteDevice,
};
use pigeon_proto::{identity_records::NetworkId, mailbox_v1::ErrorCode};
use pigeon_store::received_grants::ReceivedGrant;

use super::{CardNodes, Content, Delivery, DeviceUnreachable, Target};
use crate::{
    directory::DirectoryClient,
    error::{IntroSendError, SdkError, TransportError, is_refusal},
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    mailbox_vault::MailboxVault as _,
    messenger::{Messenger, Receiver, timestamp_ms},
    port::{DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode},
    size_class::SizeClass,
};

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// The route of one device, decided before sealing (module documentation).
    pub(super) async fn route<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
    ) -> Result<Delivery, SdkError> {
        let device = self.active_holder(target)?;
        if let Some(delivery) = self
            .put_route(
                Some(inbox),
                PutBlob::Seal(directory),
                nodes,
                target,
                &device,
            )
            .await?
        {
            return Ok(delivery);
        }
        self.intro_route(nodes, target, &device).await
    }

    /// The route of a grant-only message for device `device_id` of `peer` whose
    /// `blob` the rotation sealed for a `Put` (module documentation): a `Put`
    /// into the mailbox of the grant this device holds for it in `network`,
    /// else the intro queue through `nodes`, sealed again at the intro size.
    ///
    /// # Errors
    /// [`SdkError::PeerBundle`] with `DeviceNotActive` when the held list of
    /// `peer` does not list the device as active; [`SdkError::OwnDeviceRemoved`]
    /// for a removed device; the errors of the seal of the intro blob. A failure
    /// on the wire is in the [`Delivery`].
    pub(in crate::messenger) async fn deliver_sealed_grant(
        &self,
        nodes: &CardNodes<'_>,
        peer: &AccountId,
        device_id: DeviceId,
        network: &NetworkId,
        blob: Vec<u8>,
    ) -> Result<Delivery, SdkError> {
        let target = Target {
            peer,
            device_id,
            network,
            content: Content::GrantOnly,
        };
        let device = self.active_holder(&target)?;
        let sealed = PutBlob::<<C as DirectoryConnector>::Node>::Sealed(blob);
        if let Some(delivery) = self
            .put_route(None, sealed, nodes, &target, &device)
            .await?
        {
            return Ok(delivery);
        }
        self.intro_route(nodes, &target, &device).await
    }

    /// The active holder of the device id of `target` in the held list of its
    /// account (rule R4: a grant held for a revoked earlier holder of the id is
    /// never found, the lookup is by this key).
    fn active_holder(&self, target: &Target<'_>) -> Result<RemoteDevice, SdkError> {
        let contact = self
            .profile
            .contact_crypto(target.peer)?
            .ok_or(DirectoryError::DeviceNotActive)?;
        Ok(contact
            .holder_of(target.device_id)
            .ok_or(DirectoryError::DeviceNotActive)?)
    }

    /// The `Put` to the mailbox of a grant this device holds, with the recovery
    /// of a `DENIED`. `None` when the intro queue is the way: no grant, or a
    /// grant the node refused that the own-mailbox read did not replace. With
    /// no `inbox` to read the own mailbox with (the rotation's route), a
    /// `DENIED` is the intro queue at once.
    async fn put_route<N: DirectoryNode>(
        &self,
        inbox: Option<&mut Receiver<'profile, C::Own, C::Outbound>>,
        blob: PutBlob<'_, N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        device: &RemoteDevice,
    ) -> Result<Option<Delivery>, SdkError> {
        let Some(grant) = self.profile.held_grant(device, target.network)? else {
            return Ok(None);
        };
        let blob = match blob {
            PutBlob::Seal(directory) => self.seal(directory, target, SizeClass::MailboxPut).await?,
            PutBlob::Sealed(blob) => blob,
        };
        match self.put(nodes.mailbox, &grant, blob.clone()).await {
            Ok(()) => return Ok(Some(Delivery::Put)),
            Err(error) if is_denied(&error) => {}
            Err(error) => return Ok(Some(Delivery::Failed(error))),
        }
        // The node refused the grant: the contact may have rotated its mailbox
        // and written the new grant to ours. Read once, then retry once.
        let Some(inbox) = inbox else {
            return Ok(None);
        };
        inbox.take_grants_from_mailbox().await?;
        let Some(fresh) = self.profile.held_grant(device, target.network)? else {
            return Ok(None);
        };
        if fresh.mailbox_id() == grant.mailbox_id()
            && fresh.registration_version() == grant.registration_version()
        {
            return Ok(None);
        }
        match self.put(nodes.mailbox, &fresh, blob).await {
            Ok(()) => Ok(Some(Delivery::Put)),
            Err(error) if is_denied(&error) => Ok(None),
            Err(error) => Ok(Some(Delivery::Failed(error))),
        }
    }

    /// One `Put` of `blob` into the mailbox `grant` names, on a new class N
    /// connection to `address`, signed with the write key of the grant.
    pub(super) async fn put(
        &self,
        address: &str,
        grant: &ReceivedGrant,
        blob: Vec<u8>,
    ) -> Result<(), SdkError> {
        let mut node = self.connector.connect_outbound(address).await?;
        let permit = self.profile.refuse_when_removed()?;
        node.put(
            grant.mailbox_id(),
            blob,
            grant.write_key(),
            timestamp_ms(self.clock.as_ref())?,
            permit.into(),
        )
        .await?;
        Ok(())
    }

    /// The intro queue of `device`, through the intro nodes in card order. At
    /// each node the blob is sealed there: a session that does not exist yet is
    /// started with the bundle that node serves, then sent to that node.
    ///
    /// [`Delivery::Unreachable`] only when a node answered with a refusal and
    /// none took the blob; when no node answered at all, the failure of the
    /// last one is a [`Delivery::Failed`]: nothing was refused, so a later try
    /// can deliver (the rotation waits for it, `rotation_run/grant_queue.rs`).
    async fn intro_route(
        &self,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        device: &RemoteDevice,
    ) -> Result<Delivery, SdkError> {
        let mut refused = false;
        let mut silent = None;
        for address in nodes.intro {
            match self.intro_at(address, target, device).await? {
                IntroSent::Taken => return Ok(Delivery::Intro),
                IntroSent::Refused => refused = true,
                IntroSent::Failed(error) if is_refusal(&error) => refused = true,
                IntroSent::Unreached(error) | IntroSent::Failed(error) => silent = Some(error),
                IntroSent::Unsealed(error) => return Err(error),
            }
        }
        match silent {
            Some(error) if !refused => Ok(Delivery::Failed(SdkError::Transport(error))),
            _ => Ok(Delivery::Unreachable(DeviceUnreachable {
                device: SdkDeviceId::from_crypto(target.device_id),
            })),
        }
    }

    /// The one path of a blob to the intro queue of `device` at the node
    /// `address`: the blob is sealed at the intro size on a directory connection
    /// to that node (a session that does not exist yet is started with the
    /// bundle that node serves) and sent to it. The route and the fan-out of a
    /// linked device (`fanout.rs`) both fall to it when a `Put` is answered
    /// `DENIED`; each reads the [`IntroSent`] by its own rules.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device.
    pub(super) async fn intro_at(
        &self,
        address: &str,
        target: &Target<'_>,
        device: &RemoteDevice,
    ) -> Result<IntroSent, SdkError> {
        let connection = match self.connector.connect_directory(address).await {
            Ok(connection) => connection,
            Err(error) => return Ok(IntroSent::Unreached(error)),
        };
        let mut directory = DirectoryClient::new(connection);
        let blob = match self
            .seal(&mut directory, target, SizeClass::IntroQueue)
            .await
        {
            Ok(blob) => blob,
            Err(SdkError::Transport(error)) => return Ok(IntroSent::Failed(error)),
            Err(other) => return Ok(IntroSent::Unsealed(other)),
        };
        let mut node = match self.connector.connect_outbound(address).await {
            Ok(node) => node,
            Err(error) => return Ok(IntroSent::Unreached(error)),
        };
        let permit = self.profile.refuse_when_removed()?;
        Ok(match node.send_intro(device, blob, permit).await {
            Ok(()) => IntroSent::Taken,
            Err(IntroSendError::Transport(error)) => IntroSent::Failed(error),
            Err(
                IntroSendError::BlobSizeRefused
                | IntroSendError::TicketRefused
                | IntroSendError::PutRefused
                | IntroSendError::QueueFull,
            ) => IntroSent::Refused,
        })
    }

    pub(super) async fn seal<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        target: &Target<'_>,
        class: SizeClass,
    ) -> Result<Vec<u8>, SdkError> {
        let clock = Arc::clone(&self.clock);
        let Target {
            peer,
            device_id,
            network,
            content,
        } = *target;
        let device_id = SdkDeviceId::from_crypto(device_id);
        let network = &SdkNetworkId::from_proto(network.clone());
        match content {
            Content::Text(text) => {
                self.profile
                    .seal_for_device(
                        &self.account,
                        directory,
                        peer,
                        device_id,
                        text,
                        network,
                        class,
                        clock,
                    )
                    .await
            }
            Content::GrantOnly => {
                self.profile
                    .seal_grant_only_for_device(
                        &self.account,
                        directory,
                        peer,
                        device_id,
                        network,
                        class,
                        clock,
                    )
                    .await
            }
        }
    }
}

/// Where the blob of a `Put` comes from: sealed by the route on `directory`, or
/// sealed already by the caller (the rotation).
enum PutBlob<'a, N: DirectoryNode> {
    /// The route seals it on this directory connection.
    Seal(&'a mut DirectoryClient<N>),
    /// The blob the caller sealed.
    Sealed(Vec<u8>),
}

/// What the intro queue of a device did with one blob at one node, as facts:
/// the caller decides what each one means for its own outcome.
pub(super) enum IntroSent {
    /// The node took it.
    Taken,
    /// No connection to the node, directory or outbound.
    Unreached(TransportError),
    /// The wire failed after the connection, in the seal (the bundle fetch) or
    /// in the send.
    Failed(TransportError),
    /// The node answered and refused the blob: the ticket, the blob, its size
    /// or a full queue.
    Refused,
    /// The blob could not be sealed, for a reason that is not the wire.
    Unsealed(SdkError),
}

/// Whether the node refused with the one answer it gives for a stale grant, a
/// mailbox it does not hold and a bad proof (ADR 0021 section 2.3).
pub(super) const fn is_denied(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Transport(TransportError::Rejected(ErrorCode::Denied))
    )
}
