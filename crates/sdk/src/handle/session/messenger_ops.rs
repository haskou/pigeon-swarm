// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that run on the messenger of the owner thread and name no receiver: each calls the
//! one method of [`Messenger`](crate::Messenger) it stands for, and nothing else.

use super::{Session, message_request_ops::acceptance_error};
use crate::{
    ContactCard, ContactProfileFetch, MessagingTarget, NetworkId, NodeRoles, OwnProfile,
    PendingRotation, ProfileEdit, PublicProfile, RecheckSettings, StoredNode,
    handle::{
        command::Reply, error::HandleError, interrupts::Care, payload::LinkingStatus,
        receivers::ReceiverId, wire::Slot,
    },
    identifiers::AccountId,
    messenger::{AddedContact, HistoryRowId, KeptText, RotationGrantDelivery, RotationRunReport},
    node_address::KnownNode,
    own_recheck::NetworkNodes,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    pub(super) async fn contact_card(
        &mut self,
        mode: Care,
        roles: Slot<NodeRoles>,
        mut reply: Reply<ContactCard>,
    ) {
        let (messenger, roles) = (self.messenger, roles.into_inner());
        let driven = self
            .interrupts
            .drive(mode, &mut reply, messenger.contact_card(&roles))
            .await;
        reply.conclude(driven);
    }

    /// Opens the receiver of `network`. The one-receiver rule and the cap are checked before any
    /// node is asked, and a caller that stopped waiting leaves no receiver that nobody can name.
    pub(super) async fn publish_inbox(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        roles: Slot<NodeRoles>,
        mut reply: Reply<ReceiverId>,
    ) {
        let (messenger, network, roles) =
            (self.messenger, network.into_inner(), roles.into_inner());
        let id = match self.receivers.admit(&network) {
            Ok(id) => id,
            Err(error) => return reply.send(Err(error)),
        };
        let driven = self
            .interrupts
            .drive(mode, &mut reply, messenger.publish_inbox(&network, &roles))
            .await;
        match driven {
            Some(Ok(receiver)) => {
                self.receivers.insert(id, network, receiver);
                // A caller that left names nobody: close the receiver it never got the id of.
                if reply.offer(Ok(id)).is_some() {
                    let _ = self.receivers.close(id);
                }
            }
            Some(Err(error)) => reply.send_sdk(Err(error)),
            None => reply.send(Err(HandleError::Closed)),
        }
    }

    pub(super) async fn add_contact(
        &mut self,
        mode: Care,
        card: Slot<ContactCard>,
        mut reply: Reply<AddedContact>,
    ) {
        let (messenger, card) = (self.messenger, card.into_inner());
        let driven = self
            .interrupts
            .drive(mode, &mut reply, messenger.add_contact(&card))
            .await;
        reply.finish(driven.map(|result| result.map_err(acceptance_error)));
    }

    pub(super) async fn confirm_senders(
        &mut self,
        mode: Care,
        target: Slot<MessagingTarget>,
        mut reply: Reply<AccountId>,
    ) {
        let (messenger, target) = (self.messenger, target.into_inner());
        let driven = self
            .interrupts
            .drive(mode, &mut reply, messenger.confirm_senders(&target))
            .await;
        reply.conclude(driven);
    }

    /// Makes the target of the held contact `account`; reads the store only, so it cannot be cut
    /// short.
    pub(super) fn target_of_contact(
        &mut self,
        account: Slot<AccountId>,
        roles: Slot<NodeRoles>,
        reply: Reply<MessagingTarget>,
    ) {
        let (account, roles) = (account.into_inner(), roles.into_inner());
        reply.send_sdk(self.messenger.target_of_contact(&account, &roles));
    }

    /// Keeps the unsent text `row` of `account`, unless a receiver of its network is live: a text
    /// then goes out by a send. It has no await, so it asks no node and nothing cuts it.
    pub(super) fn keep_text(
        &mut self,
        account: Slot<AccountId>,
        row: Slot<HistoryRowId>,
        reply: Reply<KeptText>,
    ) {
        let account = account.into_inner();
        let unsent = match self
            .messenger
            .read_unsent(account.as_bytes(), row.into_inner())
        {
            Ok(unsent) => unsent,
            Err(error) => return reply.send_sdk(Err(error)),
        };
        if self.receivers.reads(unsent.network()) {
            return reply.send(Err(HandleError::ReceiverExists));
        }
        reply.send_sdk(self.messenger.keep_text(account.as_crypto(), &unsent));
    }

    pub(super) fn own_profile(&mut self, reply: Reply<Option<OwnProfile>>) {
        reply.send_sdk(self.messenger.own_profile());
    }

    pub(super) fn stored_node(&mut self, reply: Reply<Option<StoredNode>>) {
        reply.send_sdk(self.messenger.stored_node());
    }

    pub(super) fn keep_node(&mut self, node: Slot<KnownNode>, reply: Reply<()>) {
        reply.send_sdk(self.messenger.keep_node(&node.into_inner()));
    }

    pub(super) async fn publish_own_profile(
        &mut self,
        mode: Care,
        roles: Slot<NodeRoles>,
        edit: Slot<ProfileEdit>,
        mut reply: Reply<OwnProfile>,
    ) {
        let (messenger, roles, edit) = (self.messenger, roles.into_inner(), edit.into_inner());
        let driven = self
            .interrupts
            .drive(
                mode,
                &mut reply,
                messenger.publish_own_profile(&roles, edit),
            )
            .await;
        reply.conclude(driven);
    }

    pub(super) async fn fetch_contact_profile(
        &mut self,
        mode: Care,
        target: Slot<MessagingTarget>,
        mut reply: Reply<ContactProfileFetch>,
    ) {
        let (messenger, target) = (self.messenger, target.into_inner());
        let driven = self
            .interrupts
            .drive(mode, &mut reply, messenger.fetch_contact_profile(&target))
            .await;
        reply.conclude(driven);
    }

    pub(super) fn contact_profile(
        &mut self,
        account: Slot<AccountId>,
        reply: Reply<Option<PublicProfile>>,
    ) {
        reply.send_sdk(self.messenger.contact_profile(&account.into_inner()));
    }

    /// Runs the due rounds over the product queue, which delivers through this messenger. A run
    /// that shutdown or the caller cuts short resumes at the next run
    /// (`messenger/rotation_run/driver.rs`), so a close never waits for every correspondent.
    pub(super) async fn run_due_rotations(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        roles: Slot<NodeRoles>,
        mut reply: Reply<RotationRunReport>,
    ) {
        let (messenger, network, roles) =
            (self.messenger, network.into_inner(), roles.into_inner());
        let queue = RotationGrantDelivery::new(messenger, &roles);
        let driven = self
            .interrupts
            .drive(
                mode,
                &mut reply,
                messenger.run_due_rotations(&network, &roles, &queue),
            )
            .await;
        reply.conclude(driven);
    }

    pub(super) fn rotation_status(&mut self, reply: Reply<Vec<PendingRotation>>) {
        reply.send(Ok(self.messenger.rotation_status()));
    }

    /// Starts the re-check beside the commands; one runs at a time.
    pub(super) async fn start_recheck(
        &mut self,
        networks: Slot<Vec<NetworkNodes>>,
        settings: Slot<RecheckSettings>,
        reply: Reply<()>,
    ) {
        if self.interrupts.recheck.is_running() {
            return reply.send(Err(HandleError::RecheckRunning));
        }
        let recheck = self
            .messenger
            .own_list_recheck(networks.into_inner(), settings.into_inner())
            .await;
        self.interrupts.recheck.start(Box::pin(async move {
            recheck.run(std::future::pending()).await;
        }));
        reply.send(Ok(()));
    }

    pub(super) fn stop_recheck(&mut self, reply: Reply<()>) {
        self.interrupts.recheck.stop();
        reply.send(Ok(()));
    }

    pub(super) async fn linking_status(&mut self, reply: Reply<Option<LinkingStatus>>) {
        let mut linking = self.messenger.linking().lock().await;
        let status = linking.pending().map(|pending| LinkingStatus::of(pending));
        drop(linking);
        reply.send(Ok(status));
    }

    /// Ends the linking in progress, the live offer and the one sent with it.
    pub(super) async fn cancel_linking(&mut self, reply: Reply<()>) {
        self.messenger.linking().lock().await.cancel_pending();
        self.offers.clear();
        reply.send(Ok(()));
    }
}
