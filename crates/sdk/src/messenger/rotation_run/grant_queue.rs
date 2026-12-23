// SPDX-License-Identifier: AGPL-3.0-only
//! The port where the rotation queues its grant-only messages ([`GrantQueue`], with the
//! [`RotationGrantMessage`], which names a device and carries no blob) and its product
//! implementation. There is no outbox (spec section 3.11.4, R4), so the queue delivers each
//! grant-only message of a round at once, on the one per-device intro route of a send
//! (`Messenger::deliver_grant_by_intro`, `send/routes.rs`): the intro queue of the device, on
//! class N connections to the class N node of the roles, never the class U one (spec section
//! 4.5.7; ADR 0021 sections 2.5, 2.7 and 2.13). Never a `Put` (ADR 0021 section 2.16.1, item 6):
//! the route takes intro nodes and no grant, so it has no `Put` arm, and the message reaches a
//! device whether or not this device holds a grant of it. Every intro send takes its own
//! `SendPermit` (row D16).
//!
//! The round completes only when every message had its turn. A node that does not answer with a
//! refusal (`crate::error::is_refusal`; an intro route on which no node answered is such a failure)
//! leaves it pending. A device whose delivery a node refuses, or that no longer is the active
//! holder of its id, is passed over: it heals by the intro path of its account (row W8). A device
//! that had its turn, either way, gets no second message from a retry (`RotationPacing::serve`):
//! each one spends an intro ticket of the source prefix, and the last correspondents would find
//! none. Nothing here logs an account, a device, a grant or a blob.

use std::future::Future;

use pigeon_crypto::{account::AccountId, device_auth::DeviceAuthPublicKey};

use crate::identifiers::AccountId as SdkAccountId;
use crate::{
    error::{SdkError, is_refusal},
    identifiers::{DeviceId, NetworkId},
    messenger::{Delivery, Messenger, pacing::GrantRecipient},
    node_roles::NodeRoles,
    port::{DirectoryConnector, NodeConnector},
};

/// One grant-only message of a round, for one device of a correspondent
/// account: the grant of the new write key of the mailbox in `network`.
pub struct RotationGrantMessage {
    pub(super) peer: AccountId,
    pub(super) device_id: DeviceId,
    pub(super) device_key: DeviceAuthPublicKey,
    pub(super) network: NetworkId,
    /// The registration version whose write key the grant is for.
    pub(super) version: u64,
}

impl RotationGrantMessage {
    /// The correspondent account the message is for.
    #[must_use]
    pub(crate) const fn peer_crypto(&self) -> &AccountId {
        &self.peer
    }

    /// The correspondent account the message is for.
    #[must_use]
    pub fn peer(&self) -> SdkAccountId {
        SdkAccountId::from_crypto(self.peer)
    }

    /// The device of that account the message is for.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The network of the rotated mailbox.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// The device as the pacing remembers it.
    fn recipient(&self) -> GrantRecipient {
        GrantRecipient::new(&self.peer, self.device_id, &self.device_key)
    }
}

/// Where the grant-only messages of a round are queued. It stands for the outbox
/// of spec section 4.5.7 ("The mark is cleared when the node accepted version +
/// 1 and the grant-only messages are queued in the outbox"): milestone M1 has no
/// outbox (spec section 3.11.4, R4), so the run hands each round's messages to
/// this port and completes the round only when it accepted them. The product
/// implementation is [`RotationGrantDelivery`].
///
/// It is neither `Sync` nor `Send`-bound: the product queue delivers through
/// the profile, whose database connection is not `Sync`, like the run itself.
pub trait GrantQueue {
    /// Hands messages of one round on: all of them, or those collected before a
    /// node stopped answering. `Ok` only when every message given was taken or
    /// refused by a node: a caller that returned before that would lose the rest
    /// if the app closed after the round completed.
    ///
    /// # Errors
    /// Any error leaves the round pending, and it is tried again after a wait: a
    /// [`SdkError::Transport`] is a node that did not answer, every other one a
    /// failure of this device.
    fn queue(
        &self,
        messages: &[RotationGrantMessage],
    ) -> impl Future<Output = Result<(), SdkError>>;
}

/// The [`GrantQueue`] a binary hands to the rotation: it delivers through the
/// messenger it was made for, to the class N node of `roles`.
pub struct RotationGrantDelivery<'messenger, 'profile, C: NodeConnector + DirectoryConnector> {
    messenger: &'messenger Messenger<'profile, C>,
    named_node: String,
}

impl<'messenger, 'profile, C: NodeConnector + DirectoryConnector>
    RotationGrantDelivery<'messenger, 'profile, C>
{
    /// The queue of `messenger`, delivering to the class N node of `roles`:
    /// pass the roles the rotation runs with.
    #[must_use]
    pub fn new(messenger: &'messenger Messenger<'profile, C>, roles: &NodeRoles) -> Self {
        Self {
            messenger,
            named_node: roles.named().to_owned(),
        }
    }

    /// Delivers every message that had no turn yet, and stops at the first one no
    /// node answered for.
    async fn deliver_all(&self, messages: &[RotationGrantMessage]) -> Result<(), SdkError> {
        // No node of a correspondent's mailbox is proven here: the intro queue only.
        let intro = [self.named_node.as_str()];
        let pacing = &self.messenger.rotation;
        for message in messages {
            let (network, recipient) = (message.network().as_proto(), message.recipient());
            if pacing.is_served(network, message.version, &recipient) {
                continue;
            }
            let delivery = self
                .messenger
                .deliver_grant_by_intro(
                    &intro,
                    message.peer_crypto(),
                    message.device_id().to_crypto(),
                    network,
                )
                .await;
            match delivery {
                Ok(Delivery::Failed(SdkError::Transport(error)))
                | Err(SdkError::Transport(error))
                    if !is_refusal(&error) =>
                {
                    return Err(SdkError::Transport(error));
                }
                Err(SdkError::OwnDeviceRemoved) => return Err(SdkError::OwnDeviceRemoved),
                Err(error @ SdkError::Store(_)) => return Err(error),
                // Delivered; or a node refused this device (`DeviceUnreachable`
                // comes only after a refusal and names no cause: a full intro
                // queue, a spent ticket limiter and a device the node does not
                // serve are one answer), or it
                // cannot be sealed for at the intro size: passed over, so no
                // correspondent can hold the round (module documentation).
                Ok(
                    Delivery::Put
                    | Delivery::Intro
                    | Delivery::Queued
                    | Delivery::Failed(_)
                    | Delivery::Unreachable(_),
                )
                | Err(_) => pacing.serve(network, message.version, recipient),
            }
        }
        Ok(())
    }
}

impl<C: NodeConnector + DirectoryConnector> GrantQueue for RotationGrantDelivery<'_, '_, C> {
    fn queue(
        &self,
        messages: &[RotationGrantMessage],
    ) -> impl Future<Output = Result<(), SdkError>> {
        self.deliver_all(messages)
    }
}

#[cfg(test)]
mod tests;
