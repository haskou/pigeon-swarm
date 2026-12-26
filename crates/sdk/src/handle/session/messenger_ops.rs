// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that run on the messenger of the owner thread and name no receiver: each calls the
//! one method of [`Messenger`](crate::Messenger) it stands for, and nothing else.

use super::Session;
use crate::{
    ContactCard, ContactProfileFetch, MessagingTarget, NetworkAtNode, NetworkId, NodeRoles,
    OwnProfile, PendingRotation, ProfileEdit, RecheckSettings,
    handle::{
        command::Reply, error::HandleError, interrupts::Care, message_requests::acceptance_error,
        payload::LinkingStatus, profile_command::ProfileCommand, receivers::ReceiverId, wire::Slot,
    },
    identifiers::AccountId,
    messenger::{AddedContact, HistoryRowId, KeptText, RotationRunReport},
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
        network: Slot<NetworkId>,
        roles: Slot<NodeRoles>,
        mut reply: Reply<ContactCard>,
    ) {
        let (messenger, network, roles) =
            (self.messenger, network.into_inner(), roles.into_inner());
        let driven = self
            .interrupts
            .drive(mode, &mut reply, messenger.contact_card(&network, &roles))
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
        network: Slot<NetworkId>,
        card: Slot<ContactCard>,
        mut reply: Reply<AddedContact>,
    ) {
        let (messenger, network, card) = (self.messenger, network.into_inner(), card.into_inner());
        let driven = self
            .interrupts
            .drive(mode, &mut reply, messenger.add_contact(&network, &card))
            .await;
        reply.finish(driven.map(|result| result.map_err(acceptance_error)));
    }

    pub(super) async fn confirm_senders(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        target: Slot<MessagingTarget>,
        mut reply: Reply<AccountId>,
    ) {
        let (messenger, network, target) =
            (self.messenger, network.into_inner(), target.into_inner());
        let driven = self
            .interrupts
            .drive(
                mode,
                &mut reply,
                messenger.confirm_senders(&network, &target),
            )
            .await;
        reply.conclude(driven);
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

    pub(super) fn keep_node(&mut self, node: Slot<KnownNode>, reply: Reply<()>) {
        reply.send_sdk(self.messenger.keep_node(&node.into_inner()));
    }

    pub(super) async fn networks_at_node(
        &mut self,
        mode: Care,
        node: Slot<KnownNode>,
        mut reply: Reply<Vec<NetworkAtNode>>,
    ) {
        let (profile, connector) = (self.profile, &self.connector);
        let address = node.into_inner().address();
        let asked = profile.networks_at_node(connector, &address);
        let driven = self.interrupts.drive(mode, &mut reply, asked).await;
        reply.conclude(driven);
    }

    pub(super) async fn published_profile(&mut self, mode: Care, command: ProfileCommand) {
        match command {
            ProfileCommand::PublishOwn {
                network,
                roles,
                edit,
                reply,
            } => {
                self.publish_own_profile(mode, network, roles, edit, reply)
                    .await;
            }
            ProfileCommand::FetchContact {
                network,
                target,
                reply,
            } => {
                self.fetch_contact_profile(mode, network, target, reply)
                    .await;
            }
        }
    }

    async fn publish_own_profile(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        roles: Slot<NodeRoles>,
        edit: Slot<ProfileEdit>,
        mut reply: Reply<OwnProfile>,
    ) {
        let (messenger, network) = (self.messenger, network.into_inner());
        let (roles, edit) = (roles.into_inner(), edit.into_inner());
        let driven = self
            .interrupts
            .drive(
                mode,
                &mut reply,
                messenger.publish_own_profile(&network, &roles, edit),
            )
            .await;
        reply.conclude(driven);
    }

    async fn fetch_contact_profile(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        target: Slot<MessagingTarget>,
        mut reply: Reply<ContactProfileFetch>,
    ) {
        let (messenger, network, target) =
            (self.messenger, network.into_inner(), target.into_inner());
        let driven = self
            .interrupts
            .drive(
                mode,
                &mut reply,
                messenger.fetch_contact_profile(&network, &target),
            )
            .await;
        reply.conclude(driven);
    }

    /// Runs the due rounds and the messages that tell of the grant. A run that shutdown or the
    /// caller cuts short resumes at the next run (`messenger/rotation_run/driver.rs`), so a close
    /// never waits for every correspondent.
    pub(super) async fn run_due_rotations(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        roles: Slot<NodeRoles>,
        mut reply: Reply<RotationRunReport>,
    ) {
        let (network, roles) = (network.into_inner(), roles.into_inner());
        let driven = self
            .interrupts
            .drive(
                mode,
                &mut reply,
                self.messenger.run_due_rotations(&network, &roles),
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
