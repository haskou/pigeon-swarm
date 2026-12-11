// SPDX-License-Identifier: AGPL-3.0-only
//! The route of the message for one device of the recipient: a `Put` into the mailbox it granted
//! (the recovery of a `DENIED` is `answers.rs`), or its intro queue through the intro nodes of the
//! card (module documentation of [`super`], step 2).
//!
//! A `Put` goes only to the node of the recipient's mailbox that a card the recipient issued
//! names first (ADR 0021 section 2.16): with no such node (`CardNodes::mailbox` is `None`: a
//! target this device made of a held contact) the route is the intro queue, and no seal is spent
//! on a `Put`. Before the route is decided, the control `Put` copies at the head of the queue of
//! the device (the acknowledgements) end under such a target, since no node can take them
//! (`Messenger::release_stuck_controls`): they would hold the copies behind them and fill the room
//! of a text.
//!
//! The grant-only messages of the rotation take the intro route only
//! ([`Messenger::deliver_grant_by_intro`]): it takes intro nodes and no mailbox node, so it has no
//! `Put` arm a caller could reach.
//!
//! A device is [`DeviceUnreachable`] only after an intro node answered with a refusal; an intro
//! route on which no node answered leaves the copy queued ([`Delivery::Queued`]).
//!
//! Each seal of the route queues its copy with the session row (ADR 0021 section 2.6.2). One
//! message has one live copy per device: the copy of the next route takes the place of the queued
//! copy of the route before it, under the same id, in the transaction that stores its session row;
//! if that transaction fails, the copy of the route before it stays live.

use std::sync::Arc;

use pigeon_core::outbox::{MessageId as CoreMessageId, state::Trigger};
use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::DirectoryError,
    identity_records::device_list::RemoteDevice, session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{outbox::Route, received_grants::ReceivedGrant};

use super::{
    CardNodes, Content, Delivery, DeviceUnreachable, Target,
    answers::{IntroQueueAnswer, PutOutcome},
    copies::MessageId,
};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError, is_refusal},
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    mailbox_vault::MailboxVault as _,
    messenger::{Messenger, Receiver, timestamp_ms},
    port::{DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode},
    profile::{CopyRoute, QueueCopy},
    size_class::SizeClass,
};

/// The copies a new message queues behind: the device they are for and the route of the first.
pub(super) struct Ahead<'a> {
    pub(super) device: &'a RemoteDevice,
    pub(super) route: &'a Route,
}

/// What the route of one device did: its outcome, and the copy it left in the outbox, if it queued
/// one: the live copy while it is queued, else the one a node took or that ended.
pub(super) struct Routed {
    pub(super) delivery: Delivery,
    pub(super) copy: Option<MessageId>,
}

impl Routed {
    /// A route that failed with `error` before it queued anything.
    pub(super) const fn failed(error: SdkError) -> Self {
        Self {
            delivery: Delivery::Failed(error),
            copy: None,
        }
    }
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

    pub(super) async fn route_device<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        trail: &mut CopyTrail,
    ) -> Result<Delivery, SdkError> {
        let device = self.active_holder(target)?;
        // Before the room check: a control copy no node can take must not fill the room of a text.
        self.release_stuck_controls(nodes, &device, target.network)?;
        // Before the seal: a refusal by a cap spends no ratchet step, bundle fetch or network work.
        self.profile
            .check_outbox_room(&device, target.admission())?;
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
            .put_route(inbox, directory, nodes, target, &device, trail)
            .await?
        {
            return Ok(delivery);
        }
        self.intro_route(nodes, target, &device, Some(trail)).await
    }

    /// The route of a grant-only message of the rotation for device `device_id`
    /// of `peer` in `network` (module documentation): the intro queue through
    /// the nodes `intro`, in order, sealed at the intro size, and never a `Put`.
    /// The nodes name no mailbox node ([`CardNodes::intro_only`]): no node of a
    /// correspondent's mailbox is proven to the rotation, since a held grant
    /// names none (ADR 0021 section 2.16). The rotation keeps its own pending
    /// record and asks again on a retry, so no copy is queued here.
    ///
    /// # Errors
    /// [`SdkError::NoNodeAddress`] for no node; [`SdkError::PeerBundle`] with
    /// `DeviceNotActive` when the held list of `peer` does not list the device
    /// as active; [`SdkError::OwnDeviceRemoved`] for a removed device; the
    /// errors of the seal of the intro blob. A failure on the wire is in the
    /// [`Delivery`].
    pub(in crate::messenger) async fn deliver_grant_by_intro(
        &self,
        intro: &[&str],
        peer: &AccountId,
        device_id: DeviceId,
        network: &NetworkId,
    ) -> Result<Delivery, SdkError> {
        let nodes = CardNodes::intro_only(intro)?;
        let target = Target {
            peer,
            device_id,
            network,
            content: Content::GrantOnly,
        };
        let device = self.active_holder(&target)?;
        self.intro_route(&nodes, &target, &device, None).await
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
    /// of a `DENIED`. `None` when the intro queue is the way: no node of the
    /// mailbox is proven (`nodes` came from no card the recipient issued; ADR 0021
    /// section 2.16), no grant, or a grant the node refused that the own-mailbox
    /// read did not replace; the copy of the refused `Put` is ended then, so the
    /// intro blob is the one live copy.
    async fn put_route<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        device: &RemoteDevice,
        trail: &mut CopyTrail,
    ) -> Result<Option<Delivery>, SdkError> {
        // First, before the grant is read or a seal spent: a mailbox id goes only to a node the
        // recipient named for it.
        let Some(mailbox) = nodes.mailbox else {
            return Ok(None);
        };
        let Some(grant) = self.profile.held_grant(device, target.network)? else {
            return Ok(None);
        };
        let queue = target.copy(CopyRoute::Mailbox {
            network: target.network.as_bytes().to_vec(),
        });
        let blob = self
            .seal(directory, target, SizeClass::MailboxPut, Some(&queue))
            .await?;
        trail.enqueued(queue.id);
        let outcome = self
            .put_with_recovery(inbox, mailbox, device, target.network, &grant, &blob)
            .await?;
        Ok(match outcome {
            PutOutcome::Taken => Some(self.took(device, trail, Delivery::Put)),
            PutOutcome::Denied => None,
            PutOutcome::Failed(error) => Some(Delivery::Failed(error)),
        })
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
    /// bundle that node serves) and sent to it. The route falls to it after a `DENIED` or with no
    /// mailbox node; the fan-out of a linked device (`fanout.rs`) always takes it (ADR 0021
    /// section 2.16). Each reads the [`IntroSent`] by its own rules. With a `trail` the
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
        // The copy an earlier route left queued: the copy of this route takes its place under the
        // same id, in the transaction that stores the seal, never before, so a seal that fails
        // leaves the message its live copy.
        let earlier = trail
            .as_deref()
            .filter(|trail| trail.queued)
            .and_then(|trail| trail.id);
        // A new seal of a copy that an earlier node refused for good ended it: no other node
        // gets a seal of it. A kept text is the same: its id is a finished record then.
        if matches!(
            target.content,
            Content::Reseal { .. } | Content::Kept { .. }
        ) && trail
            .as_deref()
            .is_some_and(|trail| trail.id.is_some() && !trail.queued)
        {
            return Ok(IntroSent::Refused);
        }
        let queue = match trail {
            Some(_) => {
                let Some(custodian) = CardNodes::peer_id_bytes(address) else {
                    return Ok(IntroSent::Unsealed(SdkError::NoNodeAddress));
                };
                let route = CopyRoute::Intro { custodian };
                Some(match earlier {
                    Some(id) => QueueCopy::rerouted(id, route),
                    None => target.copy(route),
                })
            }
            None => None,
        };
        match self.seal_for_intro(address, target, queue.as_ref()).await? {
            IntroSeal::Blob(blob) => {
                if let (Some(trail), Some(queue)) = (trail.as_deref_mut(), &queue) {
                    trail.enqueued(queue.id);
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
        Ok(
            match IntroQueueAnswer::from(node.send_intro(device, blob, permit).await) {
                IntroQueueAnswer::Taken => {
                    if let Some(trail) = trail {
                        self.end_copy(device, trail, Trigger::NodeAccepted);
                    }
                    IntroSent::Taken
                }
                IntroQueueAnswer::Unanswered(error) => IntroSent::Failed(error),
                IntroQueueAnswer::Refused => {
                    if let Some(trail) = trail {
                        self.refused_for_good(device, trail);
                    }
                    IntroSent::Refused
                }
            },
        )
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
            ref content,
        } = *target;
        let device_id = SdkDeviceId::from_crypto(device_id);
        let network = &SdkNetworkId::from_proto(network.clone());
        match content.text_sent() {
            Some((text, sent_ms)) => {
                self.profile
                    .seal_for_device(
                        &self.account,
                        directory,
                        peer,
                        device_id,
                        text,
                        sent_ms,
                        network,
                        class,
                        clock,
                        queue,
                    )
                    .await
            }
            None => {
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
