// SPDX-License-Identifier: AGPL-3.0-only
//! A message for a device that has copies queued ahead of it: [`Messenger::queue_behind`] seals
//! it for the route of the copy ahead and sends it only after them, by the same resend as the
//! copies it waits for (for the intro queue, at the first node that answers, in the order in which
//! the copy ahead is offered). The route decision of a device with nothing queued is `routes.rs`.

use pigeon_core::outbox::state::{DeliveryState as CoreState, DropReason, FailureReason};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::outbox::Route;

use super::{
    CardNodes, Delivery, DeviceUnreachable, Target,
    reseal::ResealPass,
    routes::{Ahead, CopyTrail, IntroSeal, IntroSent},
};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    identifiers::DeviceId as SdkDeviceId,
    messenger::{Messenger, Receiver},
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
    profile::{CopyRoute, QueueCopy},
};

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// A message for a device that has copies of its network queued ahead of it: it is sealed and
    /// queued behind them, by the route the copy ahead takes (the mailbox when the device holds a
    /// grant that is not withheld and the copy ahead is a `Put` or an intro copy that starts a
    /// session, which goes there too; else the intro queue),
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
            starts_session,
            mailboxes,
        } = ahead;
        let ahead_may_be_put = match ahead {
            Route::Mailbox { .. } => true,
            Route::Intro { .. } => starts_session,
        };
        let by_put = ahead_may_be_put
            && self
                .usable_grant(inbox, device, target.used.as_proto())?
                .is_some();
        let queue = if by_put {
            let queue = target.copy(CopyRoute::Mailbox {
                network: target.used.as_proto().as_bytes().to_vec(),
            });
            self.seal(
                directory,
                target,
                crate::size_class::SizeClass::MailboxPut,
                Some(&queue),
            )
            .await?;
            queue
        } else {
            let custodian = match ahead {
                Route::Intro { custodian, .. } => Some(custodian.as_slice()),
                Route::Mailbox { .. } => None,
            };
            self.seal_behind(nodes, custodian, target).await?
        };
        trail.enqueued(queue.id);
        // The copies ahead go first, then this one, by the one resend.
        let mut pass = ResealPass {
            directory,
            nodes,
            used: target.used,
            mailboxes,
        };
        let flushed = self.flush_address(inbox, &mut pass, device).await?;
        let address = SessionRecordAddress::of(device)?;
        let state = self.profile.queue_state(&address, &queue.id)?;
        Ok(match state {
            // A node took it, last in its queue: a text awaits its acknowledgement from there.
            Some(CoreState::Sent | CoreState::AwaitingAck(_) | CoreState::Acknowledged) => {
                trail.queued = false;
                if flushed.last_was_put {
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
            // The removal of this device was stored while a copy was handed to a node.
            Some(CoreState::Dropped(
                DropReason::OwnDeviceRemovedUnsent | DropReason::OwnDeviceRemovedQueued,
            )) => {
                trail.queued = false;
                Delivery::Failed(SdkError::OwnDeviceRemoved)
            }
            Some(CoreState::Dropped(
                DropReason::NetworkEndedUnsent | DropReason::NetworkEndedQueued,
            )) => {
                trail.queued = false;
                Delivery::Failed(SdkError::NetworkNotInUse)
            }
        })
    }

    /// Seals `target` for the intro queue of the first node that gives what the seal needs, in the
    /// order in which the copy ahead, sealed for `custodian`, is offered
    /// ([`CardNodes::starting_at`]): a node that does not answer, or fails in the seal, passes
    /// the text to the next. The seal queued the copy that is returned.
    ///
    /// # Errors
    /// The failure of the last node when none gave it, with nothing queued; every other refusal of
    /// the seal.
    async fn seal_behind(
        &self,
        nodes: &CardNodes<'_>,
        custodian: Option<&[u8]>,
        target: &Target<'_>,
    ) -> Result<QueueCopy, SdkError> {
        let mut failure = SdkError::NoNodeAddress;
        for address in nodes.starting_at(custodian) {
            let custodian = CardNodes::peer_id_bytes(address).ok_or(SdkError::NoNodeAddress)?;
            let queue = target.copy(CopyRoute::Intro {
                network: target.used.as_proto().as_bytes().to_vec(),
                custodian,
            });
            match self.seal_for_intro(address, target, Some(&queue)).await? {
                IntroSeal::Blob(_) => return Ok(queue),
                IntroSeal::Ended(IntroSent::Unsealed(error)) => return Err(error),
                IntroSeal::Ended(IntroSent::Unreached(error) | IntroSent::Failed(error)) => {
                    failure = SdkError::Transport(error);
                }
                IntroSeal::Ended(IntroSent::Taken | IntroSent::NotNow | IntroSent::Refused) => {}
            }
        }
        Err(failure)
    }
}
