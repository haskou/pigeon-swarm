// SPDX-License-Identifier: AGPL-3.0-only
//! The port where the rotation queues its grant-only messages ([`GrantQueue`], with the sealed
//! [`RotationGrantMessage`]) and its product implementation. There is no outbox (spec section
//! 3.11.4, R4), so the queue delivers each grant-only message of a round at once, on the one
//! per-device intro route of a send (`Messenger::deliver_grant_by_intro`, `send/routes.rs`): the intro
//! queue of the device, on class N connections to the class N node of the roles, never the class U
//! one (spec section 4.5.7; ADR 0021 sections 2.5, 2.7 and 2.13). Never a `Put`: the grant held for
//! the device names no node, and no card the correspondent issued names the node of its mailbox,
//! so a `Put` at the class N node would show it the mailbox id beside the account whose list it
//! just served (ADR 0021 section 2.16). Every intro send takes its own `SendPermit` (row D16).
//!
//! The round completes only when its messages are delivered (all or none): a node that does not
//! answer with a refusal (`crate::error::is_refusal`; an intro route on which no node answered is
//! such a failure) leaves it pending, and the next run seals and sends again (a receiver that gets
//! one message twice keeps one grant). A device whose delivery a node refuses, or that no longer is
//! the active holder of its id, is passed over: it heals by the intro path of its account (row W8).
//! Nothing here logs an account, a device, a grant or a blob.

use std::future::Future;

use pigeon_crypto::account::AccountId;

use crate::identifiers::AccountId as SdkAccountId;
use crate::{
    error::{SdkError, is_refusal},
    identifiers::{DeviceId, NetworkId},
    messenger::{Delivery, Messenger},
    node_roles::NodeRoles,
    port::{DirectoryConnector, NodeConnector},
};

/// One sealed grant-only message of a round, for one device of a correspondent
/// account: the grant of the new write key of the mailbox in `network`.
pub struct RotationGrantMessage {
    pub(super) peer: AccountId,
    pub(super) device_id: DeviceId,
    pub(super) network: NetworkId,
    pub(super) blob: Vec<u8>,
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

    /// The device of that account the message is sealed for.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The network of the rotated mailbox.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// The sealed, padded blob.
    #[must_use]
    pub fn blob(&self) -> &[u8] {
        &self.blob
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
    /// Hands every message of one round on, all or none. `Ok` only when every
    /// message was accepted by a node: milestone M1 has no outbox, so a caller
    /// that returned before the nodes took the messages would lose them if the
    /// app closed after the round completed (spec section 3.11.4, R4: the
    /// caller keeps the message and retries; here the round stays pending).
    ///
    /// # Errors
    /// Any error leaves the round pending: it is retried at the next run.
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

    /// Delivers every message, and stops at the first one no node answered for.
    async fn deliver_all(&self, messages: &[RotationGrantMessage]) -> Result<(), SdkError> {
        // No node of a correspondent's mailbox is proven here: the intro queue only.
        let intro = [self.named_node.as_str()];
        for message in messages {
            let delivery = self
                .messenger
                .deliver_grant_by_intro(
                    &intro,
                    message.peer_crypto(),
                    message.device_id().to_crypto(),
                    message.network().as_proto(),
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
                | Err(_) => {}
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
