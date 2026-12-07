// SPDX-License-Identifier: AGPL-3.0-only
//! Sending the queued copies of the durable outbox again: the drain rules of ADR 0021 section
//! 2.6.2. The rules are `pigeon_core::outbox`, the rows are `pigeon_store::outbox`, and
//! `profile/sessions/device_send/queue.rs` joins them to the profile. A copy is stored with the
//! session row that moved (`commit.rs`); [`Messenger::resend_queued`] sends the queued ones again,
//! also after a restart.

use pigeon_core::outbox::state::{DeliveryState as CoreState, DropReason, FailureReason, Trigger};
use pigeon_crypto::{
    account::AccountId, identity_records::device_list::RemoteDevice,
    session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::outbox::{QueuedCopy, Route};

use super::{
    CardNodes, Delivery, DeviceUnreachable, Target,
    answers::{IntroQueueAnswer, PutOutcome},
    copies::MessageId,
    reseal::ResealPass,
    routes::{CopyTrail, IntroSeal, IntroSent},
};
use crate::{
    contact_card::ContactCard,
    directory::DirectoryClient,
    error::SdkError,
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    linking_code::check_node_address,
    mailbox_vault::MailboxVault as _,
    messenger::{Messenger, Receiver, timestamp_ms},
    port::{DirectoryConnector, DirectoryNode, IntroNode, NodeConnector},
    profile::CopyRoute,
};

mod pacing;

pub(crate) use self::pacing::OutboxPacing;

/// What one [`Messenger::resend_queued`] did, in counts only: it names no account, device, message
/// or network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResendReport {
    pub(super) sent: usize,
    pub(super) still_queued: usize,
    pub(super) failed: usize,
    pub(super) dropped: usize,
    pub(super) undecided: usize,
}

impl ResendReport {
    /// The copies a node took in this run, a copy sealed again included.
    #[must_use]
    pub const fn sent(&self) -> usize {
        self.sent
    }

    /// The copies of the devices this run tried that are still queued: a node did not answer, a
    /// grant is missing, or an earlier copy of the device is.
    #[must_use]
    pub const fn still_queued(&self) -> usize {
        self.still_queued
    }

    /// The copies that ended as `Failed` in this run: past their age limit at its start (every
    /// address of the account, before any node is asked), refused for good by the node they
    /// were bound to, or sent and never acknowledged (the re-sealed round, or a re-seal that found
    /// no queued room). A copy that crossed its age limit while the run was sending ends too and
    /// shows in `outbox_state`, but is not counted here.
    #[must_use]
    pub const fn failed(&self) -> usize {
        self.failed
    }

    /// The copies this run itself ended as `Dropped`: their device has no active holder in the
    /// list this run fetched, their account is no contact, or the text they carry is gone from the
    /// chat history. The copies of a key that the fetched
    /// list shows revoked are dropped inside the store of that list, before the run counts, and
    /// are not counted here ([`Messenger::outbox_state`] reads them).
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The copies awaiting their acknowledgement whose end this run could not decide because the
    /// store could not say whether the contact ever granted this device a write grant. They stay
    /// awaiting and the next run reads again.
    #[must_use]
    pub const fn undecided(&self) -> usize {
        self.undecided
    }
}

/// How the attempt to send one stored copy ended.
enum Attempt {
    /// A node took the copy.
    Taken,
    /// Nothing refused it for good: no node answered, no grant is held, or the node it is bound
    /// to is not a node of this card. It stays queued.
    Retry,
    /// The node it is bound to refused it for good.
    Refused,
    /// A `Put` copy sealed for another network than this resend names: it stays queued, and
    /// no wait is set, for nothing failed.
    OtherNetwork,
}

/// The peer id bytes of the node a card address names: the custodian an intro copy is bound to.
/// `None` for an address that is not a canonical node address ending in `/p2p/<peer id>`.
pub(super) fn peer_id_bytes(address: &str) -> Option<Vec<u8>> {
    check_node_address(address)
        .ok()
        .map(|(_address, peer)| peer.to_bytes())
}

/// The address, among the intro nodes of a card, of the node whose peer id is `custodian`.
fn custodian_address<'a>(nodes: &CardNodes<'a>, custodian: &[u8]) -> Option<&'a str> {
    nodes
        .intro
        .iter()
        .copied()
        .find(|address| peer_id_bytes(address).is_some_and(|bytes| bytes == custodian))
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// Sends again the copies the outbox holds for `account`, in the order they
    /// were queued, for the devices whose wait is over (module documentation). A front end calls
    /// it at the open and on a tick while unlocked, as it calls
    /// [`Messenger::run_due_rotations`](crate::Messenger::run_due_rotations); `network` is the
    /// network the copies were sent in, whose grants the `Put` copies go by. `card` names the nodes
    /// to ask and must be the card of `account`.
    ///
    /// A copy that no node took stays queued and the report counts it; whatever a node does is in
    /// the report, never an error. The list of the contact is fetched first, so the copies of a
    /// key it shows revoked are dropped before any is sent.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device;
    /// [`SdkError::ReceiverOfAnotherProfile`] for a receiver of another profile;
    /// [`SdkError::Transport`] when no intro node of the card answers the directory (every copy
    /// stays queued and its address waits); [`SdkError::PeerRecord`], [`SdkError::PeerBundle`]
    /// and [`SdkError::PeerEquivocation`] for records a node served that do not verify;
    /// [`SdkError::Store`] when the profile cannot read or write its records.
    pub async fn resend_queued(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        account: &crate::identifiers::AccountId,
        card: &ContactCard,
        network: &SdkNetworkId,
    ) -> Result<ResendReport, SdkError> {
        let drained = self.drain_queued(inbox, account, card, network).await;
        let ended = drained
            .as_ref()
            .is_ok_and(|report| report.sent + report.failed + report.dropped > 0);
        inbox.settle_owed_after_drain(ended).await;
        drained
    }

    /// The drain of [`Messenger::resend_queued`], before the owed acknowledgements are tried.
    async fn drain_queued(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        account: &crate::identifiers::AccountId,
        card: &ContactCard,
        network: &SdkNetworkId,
    ) -> Result<ResendReport, SdkError> {
        if !inbox.is_of(self.profile) {
            return Err(SdkError::ReceiverOfAnotherProfile);
        }
        let _ = self.profile.refuse_when_removed()?;
        self.profile.prune_finished_copies()?;
        let network = network.as_proto();
        let claimed = *account.as_crypto();
        // The card says which nodes to ask; a card of another account has no copy to send here.
        if card.account_bytes() != claimed.as_bytes() || !self.profile.queues_account(&claimed)? {
            return Ok(ResendReport::default());
        }
        let mut report = ResendReport::default();
        // The age limit needs no node and no holder: it runs first, under every address of the
        // account, so a contact whose nodes are gone still gives its room back.
        report.failed += self.profile.expire_queued_for_account(&claimed)?;
        if !self.profile.queues_account(&claimed)? {
            return Ok(report);
        }
        // What the stored contact says before any node is asked: the devices whose copies could
        // go, and whether the contact exists at all.
        let Some(held) = self.profile.contact_crypto(&claimed)? else {
            report.dropped = self.profile.drop_queued_for_gone_contact(&claimed)?;
            return Ok(report);
        };
        let before: Vec<RemoteDevice> = held.active_holders();
        // The copies a node took and nothing acknowledged: the local rules end the ones they end
        // before any node is asked, and the rest wait for the list of the contact below.
        let due_reseals = self.settle_awaiting(&claimed, &before, &mut report)?;
        // Nothing to send and nothing to seal again: no node is asked.
        if due_reseals.is_empty() && !self.profile.holds_unsent_copy(&claimed)? {
            return Ok(report);
        }
        let now_ms = timestamp_ms(self.clock.as_ref())?;
        let settings = self.profile.outbox_settings();
        let due = |device: &RemoteDevice| -> Result<bool, SdkError> {
            let address = SessionRecordAddress::of(device)?;
            Ok(self.outbox.is_due(
                address.as_str(),
                now_ms,
                u64::try_from(settings.max_delay().as_millis()).unwrap_or(u64::MAX),
            ))
        };
        let mut any_due = false;
        for device in &before {
            any_due |= due(device)?;
        }
        if !any_due {
            return Ok(report);
        }
        let addresses: Vec<&str> = card.node_addresses().collect();
        let nodes = CardNodes::of(&addresses)?;
        // A resend is a send (rule R4): the list is fetched first. A failure of the fetch keeps
        // every copy and makes every address wait, the way a failed send does.
        let fetched = self.refetch_contact(card, &nodes).await;
        let (mut directory, contact) = match fetched {
            Ok(fetched) => fetched,
            Err(error) => {
                for device in &before {
                    self.wait_after_failure(device, now_ms)?;
                }
                return Err(error);
            }
        };
        let after = contact.active_holders();
        report.dropped += self.drop_changed_holders(&before, &contact)?;
        let mut pass = ResealPass {
            directory: &mut directory,
            nodes: &nodes,
            network,
        };
        for device in &after {
            if !due(device)? {
                continue;
            }
            let waits = self
                .reseal_due(inbox, &mut pass, device, &due_reseals, &mut report)
                .await?;
            if waits {
                continue;
            }
            let flushed = self
                .flush_address(inbox, &nodes, device, network, &claimed)
                .await?;
            report.sent += flushed.sent;
            report.failed += flushed.failed;
            report.still_queued += flushed.still_queued;
        }
        Ok(report)
    }

    /// The list of the contact of `card` fetched and stored as step 1 of a send does, with the
    /// directory connection it was fetched on and the stored contact. The stores of a revocation
    /// drop the copies of the revoked keys inside their transaction.
    async fn refetch_contact(
        &self,
        card: &ContactCard,
        nodes: &CardNodes<'_>,
    ) -> Result<
        (
            DirectoryClient<<C as DirectoryConnector>::Node>,
            crate::contacts::StoredContact,
        ),
        SdkError,
    > {
        let (mut directory, peer, document) = self.resolve_at_answering_node(card, nodes).await?;
        match self.store_fetched(&mut directory, &peer, &document).await {
            Ok(contact) => Ok((directory, contact)),
            Err(refused) => Err(self.block_or(&peer, refused)),
        }
    }

    /// The copies under the address of each holder in `before` that `after` does not hold: the
    /// id has no active holder now, or another key holds it. They are dropped as
    /// `DeviceNotActive` and a new holder never gets them.
    fn drop_changed_holders(
        &self,
        before: &[RemoteDevice],
        after: &crate::contacts::StoredContact,
    ) -> Result<usize, SdkError> {
        let mut dropped = 0;
        for device in before {
            if after.ensure_holder(device).is_some() {
                continue;
            }
            let address = SessionRecordAddress::of(device)?;
            dropped += self
                .profile
                .drop_queued_for_address(&address, DropReason::DeviceNotActive)?;
            self.outbox.cleared(address.as_str());
        }
        Ok(dropped)
    }

    /// Sends the copies of `device` in the order they were queued, until the queue is empty or one
    /// stays queued. Each copy that is past its age limit ends as `Failed(Expired)` first, and is not
    /// counted (a resend ends the copies past the limit before it comes here); the send gate runs
    /// before every send.
    pub(super) async fn flush_address(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        nodes: &CardNodes<'_>,
        device: &RemoteDevice,
        network: &NetworkId,
        peer: &AccountId,
    ) -> Result<AddressFlush, SdkError> {
        let address = SessionRecordAddress::of(device)?;
        let settings = self.profile.outbox_settings();
        let mut flush = AddressFlush::default();
        // One address holds at most `per_device` copies, so a flush that goes past that is
        // looking at a head whose end did not leave the queue: it stops instead of sending it
        // for ever.
        for _ in 0..settings.per_device() {
            let Some(copy) = self.profile.queue_head(&address)? else {
                self.outbox.cleared(address.as_str());
                return Ok(flush);
            };
            let now = self.profile.outbox_now()?;
            if settings.is_expired(copy.enqueued_at(), now) {
                self.profile
                    .end_queued_copy(device, copy.id(), Trigger::AgeLimit)?;
                continue;
            }
            // A verified contact whose identity changed keeps its copies queued, not dropped.
            if self.profile.send_gate(peer).is_err() {
                flush.still_queued += 1;
                return Ok(flush);
            }
            match self.send_copy(inbox, nodes, device, network, &copy).await? {
                Attempt::Taken => {
                    self.profile
                        .end_queued_copy(device, copy.id(), Trigger::NodeAccepted)?;
                    flush.sent += 1;
                }
                Attempt::Refused => {
                    self.profile
                        .end_queued_copy(device, copy.id(), Trigger::CustodianRefused)?;
                    flush.failed += 1;
                }
                Attempt::Retry => {
                    self.wait_after_failure(device, timestamp_ms(self.clock.as_ref())?)?;
                    flush.still_queued += 1;
                    return Ok(flush);
                }
                Attempt::OtherNetwork => {
                    flush.still_queued += 1;
                    return Ok(flush);
                }
            }
        }
        Ok(flush)
    }

    /// Sets the wait of `device`'s address after one more failure: the backoff of the number of
    /// failures in a row, drawn from the hedged generator of the profile (ADR 0013 row 36).
    pub(super) fn wait_after_failure(
        &self,
        device: &RemoteDevice,
        now_ms: u64,
    ) -> Result<(), SdkError> {
        let address = SessionRecordAddress::of(device)?;
        let failures = self.outbox.failures(address.as_str());
        let wait = self
            .profile
            .outbox_settings()
            .next_attempt(failures, |bound| {
                self.profile.outbox_retry_jitter(bound, self.clock.as_ref())
            });
        let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        self.outbox.failed(
            address.as_str(),
            failures.saturating_add(1),
            now_ms.saturating_add(wait_ms),
        );
        Ok(())
    }

    /// One attempt to send the stored `copy` of `device` by the route it was sealed for.
    async fn send_copy(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        nodes: &CardNodes<'_>,
        device: &RemoteDevice,
        network: &NetworkId,
        copy: &QueuedCopy,
    ) -> Result<Attempt, SdkError> {
        match copy.route() {
            Route::Mailbox { network: bound } if bound.as_slice() != network.as_bytes() => {
                Ok(Attempt::OtherNetwork)
            }
            Route::Mailbox { .. } => self.put_copy(inbox, nodes, device, network, copy).await,
            Route::Intro { custodian } => self.intro_copy(nodes, device, custodian, copy).await,
        }
    }

    /// A `Put` copy: into the mailbox of the grant this device holds for the contact's device,
    /// with the recovery of a `DENIED` (read the own mailbox once, `Put` again when the grant
    /// changed). A copy sealed at the size of a put cannot go through the intro queue: it stays
    /// queued until a grant takes it.
    async fn put_copy(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        nodes: &CardNodes<'_>,
        device: &RemoteDevice,
        network: &NetworkId,
        copy: &QueuedCopy,
    ) -> Result<Attempt, SdkError> {
        let Some(grant) = self.profile.held_grant(device, network)? else {
            return Ok(Attempt::Retry);
        };
        let outcome = self
            .put_with_recovery(
                Some(inbox),
                nodes.mailbox,
                device,
                network,
                &grant,
                copy.blob(),
            )
            .await?;
        match outcome {
            PutOutcome::Taken => Ok(Attempt::Taken),
            PutOutcome::Failed(SdkError::OwnDeviceRemoved) => Err(SdkError::OwnDeviceRemoved),
            PutOutcome::Denied | PutOutcome::Failed(_) => Ok(Attempt::Retry),
        }
    }

    /// An intro copy: to the node of the card it is bound to and to no other (it was sealed with
    /// the bundle of that node). A card that does not name that node leaves it queued.
    async fn intro_copy(
        &self,
        nodes: &CardNodes<'_>,
        device: &RemoteDevice,
        custodian: &[u8],
        copy: &QueuedCopy,
    ) -> Result<Attempt, SdkError> {
        let Some(address) = custodian_address(nodes, custodian) else {
            return Ok(Attempt::Retry);
        };
        let Ok(mut node) = self.connector.connect_outbound(address).await else {
            return Ok(Attempt::Retry);
        };
        let permit = self.profile.refuse_when_removed()?;
        let sent = node.send_intro(device, copy.blob().to_vec(), permit).await;
        Ok(match IntroQueueAnswer::from(sent) {
            IntroQueueAnswer::Taken => Attempt::Taken,
            IntroQueueAnswer::Unanswered(_) => Attempt::Retry,
            IntroQueueAnswer::Refused => Attempt::Refused,
        })
    }

    /// A message for a device that has copies queued ahead of it: it is sealed and queued behind
    /// them, by the route of the copy ahead (the mailbox when the copy ahead is a `Put` of this
    /// network and the device holds the grant of it, else the intro queue), and sent only after
    /// them, by the same resend as the copies it waits for. Reports where that left the new copy.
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
            && self.profile.held_grant(device, target.network)?.is_some();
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
                Route::Intro { custodian } => custodian_address(nodes, custodian),
                Route::Mailbox { .. } => None,
            }
            .or_else(|| nodes.intro.first().copied())
            .ok_or(SdkError::NoNodeAddress)?;
            let bytes = peer_id_bytes(custodian).ok_or(SdkError::NoNodeAddress)?;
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
            Some(CoreState::Queued(_)) | None => Delivery::Queued,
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

    /// The state of the copy `id` of a message, as the outbox holds it now
    /// ([`DeliveryState`](super::DeliveryState)): queued, sent and awaiting its acknowledgement,
    /// or the state of its finished record;
    /// `None` for a copy that never existed or whose finished record was pruned. The id is the
    /// message id, drawn once when the text is first sent and kept across a re-seal, so it names
    /// the copy by itself, also after the key that held the device id was revoked or replaced.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the profile cannot read its records.
    pub fn outbox_state(&self, id: &MessageId) -> Result<Option<super::DeliveryState>, SdkError> {
        let state = self.profile.copy_state(&id.to_core())?;
        Ok(state.map(super::DeliveryState::from_core))
    }
}

/// The copies a new message queues behind: the device they are for and the route of the first.
pub(super) struct Ahead<'a> {
    pub(super) device: &'a RemoteDevice,
    pub(super) route: &'a Route,
}

/// What one `flush_address` did.
#[derive(Default)]
pub(super) struct AddressFlush {
    pub(super) sent: usize,
    pub(super) failed: usize,
    pub(super) still_queued: usize,
}

#[cfg(test)]
mod tests;
