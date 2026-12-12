// SPDX-License-Identifier: AGPL-3.0-only
//! A message for a device that has copies queued ahead of it: [`Messenger::queue_behind`] seals
//! it for the route of the copy ahead and sends it only after them, by the same resend as the
//! copies it waits for. The route decision of a device with nothing queued is `routes.rs`.

use pigeon_core::outbox::state::{DeliveryState as CoreState, DropReason, FailureReason};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::outbox::Route;

use super::{
    CardNodes, Delivery, DeviceUnreachable, Target,
    routes::{Ahead, CopyTrail, IntroSeal, IntroSent},
};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    identifiers::DeviceId as SdkDeviceId,
    messenger::{Messenger, Receiver},
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
    profile::CopyRoute,
};

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// A message for a device that has copies queued ahead of it: it is sealed and queued behind
    /// them, by the route of the copy ahead (the mailbox when the copy ahead is a `Put` of this
    /// network and the device holds a grant of it that is not withheld, else the intro queue),
    /// and sent only after them, by the same resend as the copies it waits for. Reports where
    /// that left the new copy.
    pub(super) async fn queue_behind<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        ahead: Ahead<'_>,
        trail: &mut CopyTrail,
    ) -> Result<Delivery, SdkError> {
        let Ahead {
            device,
            route: ahead,
        } = ahead;
        let by_put = matches!(ahead, Route::Mailbox { network } if network.as_slice() == target.network.as_bytes())
            && self
                .profile
                .held_grant(device, target.network)?
                .is_some_and(|grant| !Self::put_withheld(inbox, &grant));
        let (queue, route_is_put) = if by_put {
            let queue = target.copy(CopyRoute::Mailbox {
                network: target.network.as_bytes().to_vec(),
            });
            self.seal(
                directory,
                target,
                crate::size_class::SizeClass::MailboxPut,
                Some(&queue),
            )
            .await?;
            (queue, true)
        } else {
            let custodian = match ahead {
                Route::Intro { custodian } => nodes.custodian_address(custodian),
                Route::Mailbox { .. } => None,
            }
            .or_else(|| nodes.intro.first().copied())
            .ok_or(SdkError::NoNodeAddress)?;
            let bytes = CardNodes::peer_id_bytes(custodian).ok_or(SdkError::NoNodeAddress)?;
            let queue = target.copy(CopyRoute::Intro { custodian: bytes });
            match self.seal_for_intro(custodian, target, Some(&queue)).await? {
                IntroSeal::Blob(_) => {}
                IntroSeal::Ended(IntroSent::Unsealed(error)) => return Err(error),
                IntroSeal::Ended(IntroSent::Unreached(error) | IntroSent::Failed(error)) => {
                    return Ok(Delivery::Failed(SdkError::Transport(error)));
                }
                IntroSeal::Ended(IntroSent::Taken | IntroSent::Refused) => {
                    return Ok(Delivery::Failed(SdkError::NoNodeAddress));
                }
            }
            (queue, false)
        };
        trail.enqueued(queue.id);
        // The copies ahead go first, then this one, by the one resend.
        let peer = target.peer;
        self.flush_address(inbox, nodes, device, target.network, peer)
            .await?;
        let address = SessionRecordAddress::of(device)?;
        let state = self.profile.queue_state(&address, &queue.id)?;
        Ok(match state {
            // A node took it: a text awaits its acknowledgement from there.
            Some(CoreState::Sent | CoreState::AwaitingAck(_) | CoreState::Acknowledged) => {
                trail.queued = false;
                if route_is_put {
                    Delivery::Put
                } else {
                    Delivery::Intro
                }
            }
            Some(CoreState::Pending | CoreState::Queued(_)) | None => Delivery::Queued,
            // The copy ended in the flush above, by its real reason.
            Some(CoreState::Failed(FailureReason::Unreachable)) => {
                trail.queued = false;
                Delivery::Unreachable(DeviceUnreachable {
                    device: SdkDeviceId::from_crypto(target.device_id),
                })
            }
            // The reasons that follow a node's acceptance cannot end a copy in this flush; the
            // message is read as it is: failed, nothing to send.
            Some(CoreState::Failed(
                FailureReason::Expired | FailureReason::Unacknowledged | FailureReason::Unanswered,
            )) => {
                trail.queued = false;
                Delivery::Failed(SdkError::CopyExpired)
            }
            Some(CoreState::Dropped(
                DropReason::Revoked
                | DropReason::DeviceNotActive
                | DropReason::ContactGone
                | DropReason::AccountSealed
                | DropReason::HistoryGone,
            )) => {
                trail.queued = false;
                Delivery::Failed(SdkError::from(
                    pigeon_crypto::error::DirectoryError::DeviceNotActive,
                ))
            }
        })
    }
}
