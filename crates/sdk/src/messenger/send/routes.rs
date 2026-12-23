// SPDX-License-Identifier: AGPL-3.0-only
//! The route of the message for one device of the recipient: a `Put` into the mailbox it granted
//! (the recovery of a `DENIED` is `answers.rs`), or its intro queue through the intro nodes of the
//! card (module documentation of [`super`], step 2).
//!
//! A `Put` goes only to the node the held grant names (ADR 0021 section 2.16.1), whatever the
//! target is: the nodes of a card or of a made target are intro nodes and never take a `Put`, so a
//! mailbox id is never shown to a node the grantor did not name for it. With no grant held the
//! route is the intro queue, and no seal is spent on a `Put`; a copy sealed for a `Put` waits for
//! a grant, and goes where the grant of the moment says, also after the grant named another node.
//! A grant that names the own class U node is no grant while the roles are split
//! ([`Messenger::put_withheld`]): a new send takes the intro queue, no acknowledgement is queued
//! for it, and a copy queued earlier is settled by the flush (`withheld.rs`).
//!
//! The grant-only messages of the rotation and the fan-out take the intro route only
//! ([`Messenger::deliver_grant_by_intro`]): it takes intro nodes and no grant, so it has no `Put`
//! arm a caller could reach.
//!
//! An intro route on which no node took the copy leaves it queued ([`Delivery::Queued`]) when no
//! node answered, gave a ticket or had room (ADR 0021 section 2.6.2, rule 9). A device is
//! [`DeviceUnreachable`] when its copy ended without a node taking it ([`Delivery::Unreachable`]),
//! or, in the rotation, which queues no copy, when a node refused the message. A route that never
//! committed a copy is [`Delivery::Failed`] with its cause, so that a caller never takes it for a
//! message that is in the profile.
//!
//! Each seal of the route queues its copy with the session row (ADR 0021 section 2.6.2). One
//! message has one live copy per device: the copy of the next route takes the place of the queued
//! copy of the route before it, under the same id, in the transaction that stores its session row;
//! if that transaction fails, the copy of the route before it stays live.

use std::sync::Arc;

use pigeon_core::{
    inbox::Inbox,
    outbox::{MessageId as CoreMessageId, inbox_read::OwnMailboxes, state::Trigger},
};
use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::DirectoryError,
    identity_records::device_list::RemoteDevice, session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    outbox::{QueuedCopy, Route},
    received_grants::ReceivedGrant,
};

use super::{
    CardNodes, Content, Delivery, DeviceUnreachable, Target,
    answers::{IntroQueueAnswer, PutOutcome},
    copies::MessageId,
};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError, is_refusal},
    grant_node::address_of_node,
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    mailbox_vault::MailboxVault as _,
    messenger::{Messenger, Receiver, timestamp_ms},
    port::{DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode},
    profile::{CopyRoute, QueueCopy},
    size_class::SizeClass,
};

/// The copies a new message queues behind: the device they are for, the route of the first and
/// whether it starts a session, and what is known of the own mailboxes.
pub(super) struct Ahead<'a> {
    pub(super) device: &'a RemoteDevice,
    pub(super) route: &'a Route,
    pub(super) starts_session: bool,
    pub(super) mailboxes: &'a OwnMailboxes,
}

/// Whether the blob of `copy` starts a session: such a blob is read the same from a mailbox and
/// from an intro queue, so it may take either (ADR 0021 section 2.6.2, rule 10). A blob that
/// cannot be read counts as one that does not.
pub(super) fn starts_session(copy: &QueuedCopy) -> bool {
    Inbox::starts_session(copy.blob()).unwrap_or(false)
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

/// The copy the route of one device has queued so far, through every route it tried: the copy of
/// the next route takes its place under the same id, so at most one is live.
#[derive(Default)]
pub(super) struct CopyTrail {
    id: Option<CoreMessageId>,
    /// The copy is queued: no node took it and nothing ended it. A node that took it, or the end of
    /// the route after a refusal for good, sets this to `false` (a delivery reported as failed is
    /// then not shown as queued).
    pub(super) queued: bool,
    /// The node the copy is sealed for refused it for good. The copy ends when the route has no
    /// further node to seal it for ([`Messenger::intro_route`]).
    refused: bool,
}

impl CopyTrail {
    /// The seal of the route stored `id` in the same transaction as its session row.
    pub(super) const fn enqueued(&mut self, id: CoreMessageId) {
        self.id = Some(id);
        self.queued = true;
        self.refused = false;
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
            .route_device(
                inbox,
                directory,
                nodes,
                target,
                &OwnMailboxes::unread(),
                &mut trail,
            )
            .await
        {
            Ok(delivery) => delivery,
            Err(error) => Delivery::Failed(error),
        };
        trail.routed(delivery)
    }

    /// The route of one device, with its `trail` and what is known of the own `mailboxes`: a send
    /// read none, so it passes a queued copy of the re-sealed round over.
    pub(super) async fn route_device<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        mailboxes: &OwnMailboxes,
        trail: &mut CopyTrail,
    ) -> Result<Delivery, SdkError> {
        let device = self.active_holder(target)?;
        // Before the room check: a withheld control copy must not fill the room of a text.
        self.end_withheld_controls(inbox, &device, target.network, mailboxes)?;
        // Before the seal: a refusal by a cap spends no ratchet step, bundle fetch or network work.
        self.profile
            .check_outbox_room(&device, target.admission())?;
        let address = SessionRecordAddress::of(&device)?;
        if let Some(ahead) = self.profile.queue_head(&address, mailboxes)? {
            return self
                .queue_behind(
                    inbox,
                    directory,
                    nodes,
                    target,
                    Ahead {
                        device: &device,
                        route: ahead.route(),
                        starts_session: starts_session(&ahead),
                        mailboxes,
                    },
                    trail,
                )
                .await;
        }
        if let Some(delivery) = self
            .put_route(inbox, directory, target, &device, trail)
            .await?
        {
            return Ok(delivery);
        }
        self.intro_route(nodes, target, &device, Some(trail)).await
    }

    /// The route of a grant-only message of the rotation or the fan-out for device `device_id`
    /// of `peer` in `network` (module documentation): the intro queue through
    /// the nodes `intro`, in order, sealed at the intro size, and never a `Put`.
    /// The nodes are all intro nodes ([`CardNodes::intro_only`]). The caller keeps its own
    /// pending record and asks again on a retry, so no copy is queued here.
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

    /// The `Put` to the mailbox of a grant this device holds, at the node the grant names, with
    /// the recovery of a `DENIED`. `None` when the intro queue is the way: no grant, or a grant
    /// the node refused that the own-mailbox read did not replace; the copy of the refused `Put`
    /// stays queued until the intro copy takes its place, so one copy is live.
    async fn put_route<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        target: &Target<'_>,
        device: &RemoteDevice,
        trail: &mut CopyTrail,
    ) -> Result<Option<Delivery>, SdkError> {
        let Some(grant) = self.usable_grant(inbox, device, target.network)? else {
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
            .put_with_recovery(inbox, device, target.network, &grant, &blob)
            .await?;
        Ok(match outcome {
            PutOutcome::Taken => Some(self.took(device, trail, Delivery::Put)),
            PutOutcome::Denied => None,
            PutOutcome::Failed(error) => Some(Delivery::Failed(error)),
        })
    }

    /// The grant held for `device` in `network`, unless its `Put` is withheld
    /// ([`Messenger::put_withheld`]).
    pub(super) fn usable_grant(
        &self,
        inbox: &Receiver<'profile, C::Own, C::Outbound>,
        device: &RemoteDevice,
        network: &NetworkId,
    ) -> Result<Option<ReceivedGrant>, SdkError> {
        Ok(self
            .profile
            .held_grant(device, network)?
            .filter(|grant| !Self::put_withheld(inbox, grant)))
    }

    /// Whether a `Put` with `grant` is withheld: the grant names the node of this device's own
    /// mailbox while the roles are split, so the `Put` would show the contact's mailbox id and
    /// this device's account to the node that serves its class U reads (ADR 0021 sections 2.13.1,
    /// Q3, and 2.16.1, item 1). Nothing is sealed or sent then: the grant counts as no grant, so a
    /// new send takes the intro queue and a queued copy is settled by the flush (`withheld.rs`).
    pub(super) fn put_withheld(
        inbox: &Receiver<'profile, C::Own, C::Outbound>,
        grant: &ReceivedGrant,
    ) -> bool {
        inbox.withholds_put_with(grant)
    }

    /// A node took the copy the route queued: it ends as `Sent`, and `delivery` stands. A store
    /// that cannot write the end leaves the copy queued: it is sent once more and the receiver
    /// drops the replay (at least once, module documentation of `outbox.rs`).
    fn took(&self, device: &RemoteDevice, trail: &mut CopyTrail, delivery: Delivery) -> Delivery {
        self.end_copy(device, trail, Trigger::NodeAccepted);
        delivery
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
    /// connection to the node the grant names and to no other, signed with the write
    /// key of the grant (ADR 0021 section 2.16.1). The node of the grant is checked
    /// here, on every `Put`, with the one check of `grant_node`.
    ///
    /// # Errors
    /// [`SdkError::GrantNodeInvalid`] for a grant whose node is not a canonical node
    /// address: nothing is sent.
    pub(super) async fn put(&self, grant: &ReceivedGrant, blob: Vec<u8>) -> Result<(), SdkError> {
        // TODO: once the registrations and the message blobs are replicated between swarm
        // nodes, a `Put` may go to any node that holds the mailbox, and the one node a grant
        // names becomes a hint for the first try, or goes.
        let address = address_of_node(grant.node()).ok_or(SdkError::GrantNodeInvalid)?;
        let mut node = self.connector.connect_outbound(&address).await?;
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
    /// `trail` each seal queues its copy bound to its node; this copy takes the place
    /// of the one a route before it left queued ([`Messenger::intro_at`]).
    ///
    /// When none took the blob, a route with a `trail` answers by its copy. The last node the copy
    /// was sealed for decides: the copy ends and the device is [`Delivery::Unreachable`] when that
    /// node refused it for good, whatever a later node that got no seal failed with; else it stays
    /// queued for that node, [`Delivery::Queued`]. When no copy was ever committed (every node
    /// refused or missed the bundle fetch) it is [`Delivery::Failed`] with the cause.
    pub(super) async fn intro_route(
        &self,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        device: &RemoteDevice,
        mut trail: Option<&mut CopyTrail>,
    ) -> Result<Delivery, SdkError> {
        let offered = self
            .offer_to_intro_nodes(nodes, target, device, trail.as_deref_mut())
            .await;
        let Some(trail) = trail.filter(|trail| trail.queued && trail.refused) else {
            return offered;
        };
        self.end_copy(device, trail, Trigger::CustodianRefused);
        if trail.queued {
            // The store could not write the end: the drain asks the node once more.
            return offered;
        }
        Ok(Delivery::Unreachable(DeviceUnreachable {
            device: SdkDeviceId::from_crypto(target.device_id),
        }))
    }

    /// The loop of [`Messenger::intro_route`] over the intro nodes, which ends no copy but one a
    /// node took.
    ///
    /// When none took the blob, with a `trail`: [`Delivery::Queued`] when its copy is still queued,
    /// bound to the last node it was sealed for, and [`Delivery::Failed`] with the cause when it
    /// never committed one. Without a `trail` it is [`Delivery::Unreachable`] when a node answered
    /// with a refusal (no ticket and no room included), and when no node answered at all the
    /// failure of the last one is a [`Delivery::Failed`]: nothing was refused, so a later try can
    /// deliver (the rotation waits for it, `rotation_run/grant_queue.rs`).
    async fn offer_to_intro_nodes(
        &self,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        device: &RemoteDevice,
        mut trail: Option<&mut CopyTrail>,
    ) -> Result<Delivery, SdkError> {
        let mut refused = false;
        let mut refusal = None;
        let mut silent = None;
        for address in nodes.intro {
            match self
                .intro_at(address, target, device, trail.as_deref_mut())
                .await?
            {
                IntroSent::Taken => return Ok(Delivery::Intro),
                IntroSent::NotNow | IntroSent::Refused => refused = true,
                IntroSent::Failed(error) if is_refusal(&error) => {
                    refused = true;
                    refusal = Some(error);
                }
                IntroSent::Unreached(error) | IntroSent::Failed(error) => silent = Some(error),
                IntroSent::Unsealed(error) => return Err(error),
            }
        }
        if trail.as_deref().is_some_and(|trail| trail.queued) {
            return Ok(Delivery::Queued);
        }
        if trail.is_some_and(|trail| trail.id.is_none()) {
            let cause = silent.or(refusal);
            return Ok(Delivery::Failed(
                cause.map_or(SdkError::NoNodeAddress, SdkError::Transport),
            ));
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
    /// mailbox node; a grant-only message ([`Messenger::deliver_grant_by_intro`]) always takes it
    /// (ADR 0021 section 2.16). Each reads the [`IntroSent`] by its own rules. With a `trail` the
    /// seal queues its copy, bound to this node (the custodian), and the copy
    /// ends here when the node took it; a refusal for good is noted in the `trail`, and the next
    /// node gets a new seal under the same id.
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
    /// as `Sent` when the node took it and stays queued otherwise; a refusal for good is noted in
    /// the `trail`, for the end of the route.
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
                IntroQueueAnswer::NotNow => IntroSent::NotNow,
                IntroQueueAnswer::Refused => {
                    if let Some(trail) = trail {
                        trail.refused = true;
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
    /// The node gave no ticket or has no room now.
    NotNow,
    /// The node answered and refused the blob for good: its size, or the put.
    Refused,
    /// The blob could not be sealed, for a reason that is not the wire.
    Unsealed(SdkError),
}
