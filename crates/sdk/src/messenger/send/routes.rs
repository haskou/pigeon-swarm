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
//! route on which no node answered leaves the copy queued ([`Delivery::Queued`]).
//!
//! A send is kept (module documentation of [`super::outbox`]): each seal of the route queues its
//! copy in the transaction that stores the session row, and the route ends the copy once a node
//! took it. A copy that no node took stays queued and the drain sends it again. One message has one
//! live copy per device: the copy of a route that was left for the next one (a `DENIED` grant, an
//! intro node that did not answer) is ended, so a later resend can never deliver the message twice.

use std::sync::Arc;

use pigeon_core::outbox::{MessageId as CoreMessageId, state::Trigger};
use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::DirectoryError,
    identity_records::device_list::RemoteDevice, session::record::SessionRecordAddress,
};
use pigeon_proto::{identity_records::NetworkId, mailbox_v1::ErrorCode};
use pigeon_store::received_grants::ReceivedGrant;

use super::{
    CardNodes, Content, Delivery, DeviceUnreachable, Target,
    copies::MessageId,
    outbox::{Ahead, peer_id_bytes},
};
use crate::{
    directory::DirectoryClient,
    error::{IntroSendError, SdkError, TransportError, is_refusal},
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    mailbox_vault::MailboxVault as _,
    messenger::{Messenger, Receiver, timestamp_ms},
    port::{DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode},
    profile::{CopyRoute, QueueCopy},
    size_class::SizeClass,
};

/// What the route of one device did: its outcome, and the copy it left in the outbox, if it queued
/// one: the live copy while it is queued, else the one a node took or that ended.
pub(super) struct Routed {
    pub(super) delivery: Delivery,
    pub(super) copy: Option<MessageId>,
}

/// The copy the route of one device has queued so far, through every route it tried: a route that
/// is left for the next one ends its copy first, so at most one is live.
#[derive(Default)]
pub(super) struct CopyTrail {
    id: Option<CoreMessageId>,
    /// The copy is queued: no node took it and nothing ended it. A node that took or refused it
    /// sets this to `false` (a delivery reported as failed is then not shown as queued).
    pub(super) queued: bool,
}

impl CopyTrail {
    /// The seal of the route stored `id` in the same transaction as its session row.
    pub(super) const fn enqueued(&mut self, id: CoreMessageId) {
        self.id = Some(id);
        self.queued = true;
    }

    /// The outcome of the route as it is reported: a copy that is still queued
    /// turns a failed attempt into [`Delivery::Queued`], the outbox sends it again.
    fn routed(self, delivery: Delivery) -> Routed {
        let delivery = match delivery {
            Delivery::Failed(_) if self.queued => Delivery::Queued,
            other => other,
        };
        Routed {
            delivery,
            copy: self.id.map(MessageId::from_core),
        }
    }
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// The route of one device, decided before sealing (module documentation). Never an error: a
    /// failure is the [`Delivery`], and the copy the route queued before it is in the result.
    pub(super) async fn route<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
    ) -> Routed {
        let mut trail = CopyTrail::default();
        let delivery = match self
            .route_device(inbox, directory, nodes, target, &mut trail)
            .await
        {
            Ok(delivery) => delivery,
            Err(error) => Delivery::Failed(error),
        };
        trail.routed(delivery)
    }

    async fn route_device<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        trail: &mut CopyTrail,
    ) -> Result<Delivery, SdkError> {
        let device = self.active_holder(target)?;
        // Before the seal: a refusal by a cap spends no ratchet step, bundle fetch or network work.
        self.profile.check_outbox_room(&device)?;
        let address = SessionRecordAddress::of(&device)?;
        if let Some(ahead) = self.profile.queue_head(&address)? {
            return self
                .queue_behind(
                    inbox,
                    directory,
                    nodes,
                    target,
                    Ahead {
                        device: &device,
                        route: ahead.route(),
                    },
                    trail,
                )
                .await;
        }
        if let Some(delivery) = self
            .put_route(
                Some(inbox),
                PutBlob::Seal(directory),
                nodes,
                target,
                &device,
                trail,
            )
            .await?
        {
            return Ok(delivery);
        }
        self.intro_route(nodes, target, &device, Some(trail)).await
    }

    /// The route of a grant-only message for device `device_id` of `peer` whose
    /// `blob` the rotation sealed for a `Put` (module documentation): a `Put`
    /// into the mailbox of the grant this device holds for it in `network`,
    /// else the intro queue through `nodes`, sealed again at the intro size.
    /// The rotation keeps its own pending record and seals again on a retry, so
    /// no copy is queued here.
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
        let mut trail = CopyTrail::default();
        if let Some(delivery) = self
            .put_route(None, sealed, nodes, &target, &device, &mut trail)
            .await?
        {
            return Ok(delivery);
        }
        self.intro_route(nodes, &target, &device, None).await
    }

    /// The active holder of the device id of `target` in the held list of its
    /// account (rule R4: a grant held for a revoked earlier holder of the id is
    /// never found, the lookup is by this key).
    pub(super) fn active_holder(&self, target: &Target<'_>) -> Result<RemoteDevice, SdkError> {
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
    /// grant the node refused that the own-mailbox read did not replace; the copy of the
    /// refused `Put` is ended then, so the intro blob is the one live copy. With
    /// no `inbox` to read the own mailbox with (the rotation's route), a
    /// `DENIED` is the intro queue at once.
    async fn put_route<N: DirectoryNode>(
        &self,
        inbox: Option<&mut Receiver<'profile, C::Own, C::Outbound>>,
        blob: PutBlob<'_, N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        device: &RemoteDevice,
        trail: &mut CopyTrail,
    ) -> Result<Option<Delivery>, SdkError> {
        let Some(grant) = self.profile.held_grant(device, target.network)? else {
            return Ok(None);
        };
        let blob = match blob {
            PutBlob::Seal(directory) => {
                let queue = QueueCopy::fresh(CopyRoute::Mailbox {
                    network: target.network.as_bytes().to_vec(),
                });
                let blob = self
                    .seal(directory, target, SizeClass::MailboxPut, Some(&queue))
                    .await?;
                trail.enqueued(queue.id);
                blob
            }
            PutBlob::Sealed(blob) => blob,
        };
        match self.put(nodes.mailbox, &grant, blob.clone()).await {
            Ok(()) => return Ok(Some(self.took(device, trail, Delivery::Put))),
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
        if (fresh.mailbox_id(), fresh.registration_version())
            == (grant.mailbox_id(), grant.registration_version())
        {
            return Ok(None);
        }
        match self.put(nodes.mailbox, &fresh, blob).await {
            Ok(()) => Ok(Some(self.took(device, trail, Delivery::Put))),
            Err(error) if is_denied(&error) => Ok(None),
            Err(error) => Ok(Some(Delivery::Failed(error))),
        }
    }

    /// A node took the copy the route queued: it ends as `Sent`, and `delivery` stands. A store
    /// that cannot write the end leaves the copy queued: it is sent once more and the receiver
    /// drops the replay (at least once, module documentation of `outbox.rs`).
    fn took(&self, device: &RemoteDevice, trail: &mut CopyTrail, delivery: Delivery) -> Delivery {
        self.end_copy(device, trail, Trigger::NodeAccepted);
        delivery
    }

    /// The node an intro copy is bound to refused it for good: it ends as `Failed(Unreachable)`.
    fn refused_for_good(&self, device: &RemoteDevice, trail: &mut CopyTrail) {
        self.end_copy(device, trail, Trigger::CustodianRefused);
    }

    fn end_copy(&self, device: &RemoteDevice, trail: &mut CopyTrail, trigger: Trigger) {
        if !trail.queued {
            return;
        }
        if let Some(id) = &trail.id
            && self.profile.end_queued_copy(device, id, trigger).is_err()
        {
            // Left queued: the drain sends it once more.
            return;
        }
        trail.queued = false;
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
    /// started with the bundle that node serves, then sent to that node. With a
    /// `trail` each seal queues its copy bound to its node; the copy a route
    /// before it left queued ends when this one is queued ([`Messenger::intro_at`]).
    ///
    /// [`Delivery::Unreachable`] only when a node answered with a refusal and
    /// none took the blob; when no node answered at all, the failure of the
    /// last one is a [`Delivery::Failed`]: nothing was refused, so a later try
    /// can deliver (the rotation waits for it, `rotation_run/grant_queue.rs`), and
    /// the last copy stays queued.
    async fn intro_route(
        &self,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        device: &RemoteDevice,
        mut trail: Option<&mut CopyTrail>,
    ) -> Result<Delivery, SdkError> {
        let mut refused = false;
        let mut silent = None;
        for address in nodes.intro {
            match self
                .intro_at(address, target, device, trail.as_deref_mut())
                .await?
            {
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
    /// `DENIED`; each reads the [`IntroSent`] by its own rules. With a `trail` the
    /// seal queues its copy, bound to this node (the custodian), and the copy
    /// ends here when the node took it or refused it for good.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device.
    pub(super) async fn intro_at(
        &self,
        address: &str,
        target: &Target<'_>,
        device: &RemoteDevice,
        mut trail: Option<&mut CopyTrail>,
    ) -> Result<IntroSent, SdkError> {
        let queue = match trail {
            Some(_) => {
                let Some(custodian) = peer_id_bytes(address) else {
                    return Ok(IntroSent::Unsealed(SdkError::NoNodeAddress));
                };
                Some(QueueCopy::fresh(CopyRoute::Intro { custodian }))
            }
            None => None,
        };
        // The copy an earlier route left queued: it ends once this one is stored, never before, so
        // a seal that fails leaves the message its live copy.
        let earlier = trail
            .as_deref()
            .filter(|trail| trail.queued)
            .and_then(|trail| trail.id);
        match self.seal_for_intro(address, target, queue.as_ref()).await? {
            IntroSeal::Blob(blob) => {
                if let (Some(trail), Some(queue)) = (trail.as_deref_mut(), &queue) {
                    trail.enqueued(queue.id);
                    if let Some(earlier) = earlier {
                        // Left queued when the store cannot write: sent once more, then the
                        // receiver drops the replay.
                        let _ = self.profile.end_queued_copy(
                            device,
                            &earlier,
                            Trigger::CustodianRefused,
                        );
                    }
                }
                self.send_intro_blob(address, device, blob, trail).await
            }
            IntroSeal::Ended(sent) => Ok(sent),
        }
    }

    /// The intro blob of `target` at `address`, sealed on a directory connection to that node and,
    /// with a `queue`, stored as a queued copy in the same transaction as its session row.
    /// [`IntroSeal::Ended`] is the answer when the seal itself ended the attempt.
    pub(super) async fn seal_for_intro(
        &self,
        address: &str,
        target: &Target<'_>,
        queue: Option<&QueueCopy>,
    ) -> Result<IntroSeal, SdkError> {
        let connection = match self.connector.connect_directory(address).await {
            Ok(connection) => connection,
            Err(error) => return Ok(IntroSeal::Ended(IntroSent::Unreached(error))),
        };
        let mut directory = DirectoryClient::new(connection);
        match self
            .seal(&mut directory, target, SizeClass::IntroQueue, queue)
            .await
        {
            Ok(blob) => Ok(IntroSeal::Blob(blob)),
            Err(SdkError::Transport(error)) => Ok(IntroSeal::Ended(IntroSent::Failed(error))),
            Err(other) => Ok(IntroSeal::Ended(IntroSent::Unsealed(other))),
        }
    }

    /// `blob`, sealed for the node `address`, sent to its intro queue. A copy of the `trail` ends
    /// as `Sent` when the node took it and as `Failed(Unreachable)` when it refused it.
    async fn send_intro_blob(
        &self,
        address: &str,
        device: &RemoteDevice,
        blob: Vec<u8>,
        trail: Option<&mut CopyTrail>,
    ) -> Result<IntroSent, SdkError> {
        let mut node = match self.connector.connect_outbound(address).await {
            Ok(node) => node,
            Err(error) => return Ok(IntroSent::Unreached(error)),
        };
        let permit = self.profile.refuse_when_removed()?;
        Ok(match node.send_intro(device, blob, permit).await {
            Ok(()) => {
                if let Some(trail) = trail {
                    self.end_copy(device, trail, Trigger::NodeAccepted);
                }
                IntroSent::Taken
            }
            Err(IntroSendError::Transport(error)) => IntroSent::Failed(error),
            Err(
                IntroSendError::BlobSizeRefused
                | IntroSendError::TicketRefused
                | IntroSendError::PutRefused
                | IntroSendError::QueueFull,
            ) => {
                if let Some(trail) = trail {
                    self.refused_for_good(device, trail);
                }
                IntroSent::Refused
            }
        })
    }

    pub(super) async fn seal<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        target: &Target<'_>,
        class: SizeClass,
        queue: Option<&QueueCopy>,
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
                        queue,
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
                        queue,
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

/// What sealing a blob for the intro queue of one node came to.
pub(super) enum IntroSeal {
    /// The blob, sealed at the intro size, with its copy queued when the seal was asked for one.
    Blob(Vec<u8>),
    /// The seal itself ended the attempt: no connection, a failed bundle fetch, a refusal.
    Ended(IntroSent),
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
