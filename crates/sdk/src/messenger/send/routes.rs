// SPDX-License-Identifier: AGPL-3.0-only
//! The route of the message for one device of the recipient: a `Put` into the
//! mailbox it granted (with the recovery of a `DENIED`), or its intro queue
//! through the intro nodes of the card (module documentation of
//! [`super`], step 3).

use std::sync::Arc;

use pigeon_core::payload::SizeClass;
use pigeon_crypto::{error::DirectoryError, identity_records::device_list::RemoteDevice};
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_store::received_grants::ReceivedGrant;

use super::{CardNodes, Content, Delivery, DeviceUnreachable, Target};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    mailbox_vault::MailboxVault as _,
    messenger::{Messenger, Receiver, timestamp_ms},
    port::{DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode},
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
        let contact = self
            .profile
            .contact(target.peer)?
            .ok_or(DirectoryError::DeviceNotActive)?;
        let device = contact
            .device_list()
            .active_device(target.device_id)
            .ok_or(DirectoryError::DeviceNotActive)?;
        if let Some(delivery) = self
            .put_route(inbox, directory, nodes, (target, &device))
            .await?
        {
            return Ok(delivery);
        }
        self.intro_route(nodes, target, &device).await
    }

    /// The `Put` to the mailbox of a grant this device holds, with the recovery
    /// of a `DENIED`. `None` when the intro queue is the way: no grant, or a
    /// grant the node refused that the own-mailbox read did not replace.
    async fn put_route<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        (target, device): (&Target<'_>, &RemoteDevice),
    ) -> Result<Option<Delivery>, SdkError> {
        let Some(grant) = self.profile.held_grant(device, target.network)? else {
            return Ok(None);
        };
        let blob = self.seal(directory, target, SizeClass::MailboxPut).await?;
        match self.put(nodes.mailbox, &grant, blob.clone()).await {
            Ok(()) => return Ok(Some(Delivery::Put)),
            Err(error) if is_denied(&error) => {}
            Err(error) => return Ok(Some(Delivery::Failed(error))),
        }
        // The node refused the grant: the contact may have rotated its mailbox
        // and written the new grant to ours. Read once, then retry once.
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
    async fn put(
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
    async fn intro_route(
        &self,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        device: &RemoteDevice,
    ) -> Result<Delivery, SdkError> {
        for address in nodes.intro {
            let Ok(connection) = self.connector.connect_directory(address).await else {
                continue;
            };
            let mut directory = DirectoryClient::new(connection);
            let blob = match self
                .seal(&mut directory, target, SizeClass::IntroQueue)
                .await
            {
                Ok(blob) => blob,
                Err(SdkError::Transport(_)) => continue,
                Err(other) => return Err(other),
            };
            let Ok(mut node) = self.connector.connect_outbound(address).await else {
                continue;
            };
            let permit = self.profile.refuse_when_removed()?;
            if node.send_intro(device, blob, permit).await.is_ok() {
                return Ok(Delivery::Intro);
            }
        }
        Ok(Delivery::Unreachable(DeviceUnreachable {
            device: target.device_id,
        }))
    }

    async fn seal<N: DirectoryNode>(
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

/// Whether the node refused with the one answer it gives for a stale grant, a
/// mailbox it does not hold and a bad proof (ADR 0021 section 2.3).
const fn is_denied(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Transport(TransportError::Rejected(ErrorCode::Denied))
    )
}
