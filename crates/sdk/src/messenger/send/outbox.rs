// SPDX-License-Identifier: AGPL-3.0-only
//! Sending the queued copies of the durable outbox again: the drain rules of ADR 0021 section
//! 2.6.2. The rules are `pigeon_core::outbox`, the rows are `pigeon_store::outbox`, and
//! `profile/sessions/device_send/queue.rs` joins them to the profile. A copy is stored with the
//! session row that moved (`commit.rs`); [`Messenger::resend_queued`] sends the queued ones again,
//! also after a restart. A text kept as a pending row (ADR 0021 section 2.6.2, "Pending") is
//! settled first, by the verdict of `pending.rs` for each row, and sealed per device before the
//! queued copies of that device are sent.
//!
//! A drain is of one network. A text, a copy or an owed acknowledgement of another network causes
//! no request and no change of its row, but for the local ends that apply in every network: the age
//! limit, a re-sealed round nothing answered, a holder, contact or history row that is gone. It
//! goes out when its own network is drained, and the report counts it as left until then.

use pigeon_core::outbox::{
    inbox_read::QueuedAge,
    left::{AddressToSend, AwaitingCopy, Left},
    state::{DeliveryState as CoreState, DropReason, Trigger},
};
use pigeon_crypto::{
    account::AccountId, identity_records::device_list::RemoteDevice,
    session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::{OutboxError, StoreError},
    outbox::{QueuedCopy, Route},
};

use super::{
    CardNodes,
    answers::PutOutcome,
    copies::MessageId,
    report::ResendReport,
    reseal::{ResealEnd, ResealPass},
    withheld::Settled,
};
use crate::{
    contact_card::ContactCard,
    directory::DirectoryClient,
    error::SdkError,
    identifiers::NetworkId as SdkNetworkId,
    messaging_target::{AsMessagingTarget, MessagingTarget},
    messenger::{Messenger, Receiver, timestamp_ms},
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
    profile::{UseOfNetwork, duration_ms},
};

/// How the attempt to send one stored copy ended.
pub(super) enum Attempt {
    /// The node of a grant took the copy.
    Put,
    /// An intro node took the copy.
    Intro,
    /// Nothing ended it: no node answered, no grant is held, or an intro node gave no ticket or had
    /// no room. It stays queued.
    Retry,
    /// Every node it can go to refused it for good, or it is a control copy that starts no session
    /// and no node had a ticket or room for it while a grant is held.
    Refused,
    /// The history row of its text is gone: it ended here as dropped.
    Dropped,
    /// Its grant was refused, or it was acknowledged while a node was asked: the head of the queue
    /// is read again and settled by what holds now.
    LookAgain,
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// Sends again the copies the outbox holds for `account`, in the order they
    /// were queued, for the devices whose wait is over (module documentation). A front end calls
    /// it at the open and on a tick while unlocked, as it calls
    /// [`Messenger::run_due_rotations`](crate::Messenger::run_due_rotations), once for each network
    /// of the profile: only the copies that were sent in `network`, which `inbox` must read, go
    /// out, and the others are left for a resend in their own network. `target` names the
    /// nodes to ask and must name `account`: a [`ContactCard`] the recipient issued, or a
    /// [`MessagingTarget`] this device made of the held contact; a `Put` copy goes to the node the
    /// held grant names, whichever target is passed (ADR 0021 section 2.16.1).
    ///
    /// A copy that no node took stays queued and the report counts it; whatever a node does is in
    /// the report, never an error. The list of the contact is fetched first, so the copies of a
    /// key it shows revoked are dropped before any is sent.
    ///
    /// The report also says what is left, read from the stored rows after the run: the copies
    /// and kept texts still to send, the copies awaiting their acknowledgement and the time of
    /// the next attempt ([`ResendReport::to_send`]). The counts of the run are zero for an address
    /// that waits, so a caller that retries decides on what is left, never on them.
    ///
    /// The inbox comes first: when the wait of a copy that a node took is over, or a copy that was
    /// sealed again is still queued, the own mailbox of `inbox` is fetched once, and nothing in it
    /// is opened, handed out or confirmed. Until the mailbox of its network was read to empty the
    /// copy keeps its state, is not sent, and [`ResendReport::waiting_for_inbox`] counts it. Read
    /// the inbox of every network of the profile until it gives nothing, then resend again at once.
    /// If that resend still counts copies, or the inbox cannot be read, wait as after a failed send
    /// before the next try.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device;
    /// [`SdkError::ReceiverOfAnotherProfile`] for a receiver of another profile and
    /// [`SdkError::ReceiverOfAnotherNetwork`] for one that does not read `network`;
    /// [`SdkError::NetworkNotInUse`] when the use that `inbox` was opened in ended, before the call
    /// or during it;
    /// [`SdkError::Transport`] when no intro node of the card answers the directory (every copy
    /// stays queued and its address waits); [`SdkError::PeerRecord`], [`SdkError::PeerBundle`]
    /// and [`SdkError::PeerEquivocation`] for records a node served that do not verify;
    /// [`SdkError::ProfileNotAContact`] when the contact was deleted while its list was fetched: it
    /// is not written back;
    /// [`SdkError::Store`] when the profile cannot read or write its records.
    pub async fn resend_queued<T: AsMessagingTarget + ?Sized>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        account: &crate::identifiers::AccountId,
        target: &T,
        network: &SdkNetworkId,
    ) -> Result<ResendReport, SdkError> {
        // Before the drain and the settle after it: both ask nodes in the network of the receiver.
        inbox.check_reads(self.profile, network.as_proto())?;
        let target = target.messaging_target();
        let drained = self.drain_queued(inbox, account, &target, network).await;
        let ended = drained
            .as_ref()
            .is_ok_and(|report| report.sent + report.failed + report.dropped > 0);
        inbox.settle_owed_after_drain(ended).await;
        let mut report = drained?;
        // An end of the use of the network took its copies away meanwhile: the counts of this run
        // would say that nothing was left to do.
        self.profile.check_use(inbox.used())?;
        report.left = self.left_of(account.as_crypto())?;
        Ok(report)
    }

    /// What the outbox holds for `account` after a run, read from the stored rows and the waits of
    /// this open, in every network: the copies and kept texts to send, the copies awaiting their
    /// acknowledgement and the earliest time a resend has something to do
    /// (`pigeon_core::outbox::left`).
    fn left_of(&self, account: &AccountId) -> Result<Left, SdkError> {
        let rows = self.profile.outbox_left_rows(account)?;
        let now_ms = timestamp_ms(self.clock.as_ref())?;
        let settings = self.profile.outbox_settings();
        let longest_ms = duration_ms(settings.max_delay());
        let to_send: Vec<AddressToSend> = rows
            .to_send
            .iter()
            .map(|row| AddressToSend {
                copies: row.copies,
                due_ms: self
                    .outbox
                    .earliest_due_at(&row.address, now_ms, longest_ms),
            })
            .collect();
        let mut awaiting = Vec::with_capacity(rows.awaiting.len());
        for row in &rows.awaiting {
            let network = NetworkId::new(row.network.clone())
                .map_err(|_| StoreError::from(OutboxError::RecordMalformed))?;
            awaiting.push(AwaitingCopy {
                reseal_due_ms: settings.reseal_due_ms(row.wait, now_ms),
                address_due_ms: self
                    .outbox
                    .due_at(&row.address, &network, now_ms, longest_ms),
            });
        }
        Ok(Left::of(&to_send, &awaiting))
    }

    /// The drain of [`Messenger::resend_queued`], before the owed acknowledgements are tried.
    async fn drain_queued(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        account: &crate::identifiers::AccountId,
        target: &MessagingTarget,
        network: &SdkNetworkId,
    ) -> Result<ResendReport, SdkError> {
        let card = target.card();
        let network = network.as_proto();
        let used = &inbox.used().clone();
        self.first_own_check_over(network).await;
        self.refuse_when_removed_dropping()?;
        self.profile.check_use(used)?;
        self.profile.prune_finished_copies()?;
        let claimed = *account.as_crypto();
        // The card says which nodes to ask; a card of another account has no copy to send here.
        if card.account_bytes() != claimed.as_bytes() || !self.profile.queues_account(&claimed)? {
            return Ok(ResendReport::default());
        }
        let mut report = ResendReport::default();
        // The age limit needs no node of the contact and no holder: it runs first, under every
        // address of the account, so a contact whose nodes are gone still gives its room back.
        let aged = self
            .profile
            .expire_queued_for_account(&claimed, &self.profile.own_mailboxes(network, None)?)?;
        report.failed += aged.ended;
        if !self.profile.queues_account(&claimed)? {
            return Ok(report);
        }
        // The look waits for the own mailbox node, so everything below is read after it.
        let mailboxes = self
            .look_when_due(inbox, &claimed, network, aged.waiting_for_inbox > 0)
            .await?;
        // What the stored contact says before any other node is asked: the devices whose copies
        // could go, and whether the contact exists at all.
        let Some(held) = self.profile.contact_crypto(&claimed)? else {
            report.dropped = self.profile.drop_queued_for_gone_contact(&claimed)?;
            return Ok(report);
        };
        let aged = self.end_aged_after_look(&claimed, aged, &mailboxes, &mut report)?;
        let before: Vec<RemoteDevice> = held.active_holders();
        // The copies a node took and nothing acknowledged: the local rules end the ones they end
        // before any other node is asked, and the rest wait for the list of the contact below.
        let due_reseals = self
            .settle_awaiting(&claimed, &before, &mailboxes, &mut report)
            .await?;
        // The kept texts the local rules end or let move, before any other node is asked.
        let due_pending = self
            .settle_pending(&claimed, &before, network, &mut report)
            .await?;
        // Nothing to send and nothing to seal: no other node is asked. A copy that waits for the
        // inbox and a copy of another network are queued and not sent.
        if due_reseals.is_empty() && due_pending.is_empty() && aged.sendable == 0 {
            return Ok(report);
        }
        let now_ms = timestamp_ms(self.clock.as_ref())?;
        let settings = self.profile.outbox_settings();
        let due = |device: &RemoteDevice| -> Result<bool, SdkError> {
            let address = SessionRecordAddress::of(device)?;
            Ok(self.outbox.is_due(
                address.as_str(),
                network,
                now_ms,
                duration_ms(settings.max_delay()),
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
        let nodes = target.nodes(&addresses)?;
        // A resend is a send (rule R4): the list is fetched first. A failure of the fetch keeps
        // every copy and makes every address wait, the way a failed send does.
        let fetched = self.refetch_contact(used, card, &nodes).await;
        let (mut directory, contact) = match fetched {
            Ok(fetched) => fetched,
            Err(error) => {
                for device in &before {
                    self.wait_after_failure(device, network, now_ms)?;
                }
                return Err(error);
            }
        };
        let after = contact.active_holders();
        report.dropped += self.drop_changed_holders(&before, &contact)?;
        let mut pass = ResealPass {
            directory: &mut directory,
            nodes: &nodes,
            used,
            mailboxes: &mailboxes,
        };
        for device in &after {
            if !due(device)? {
                continue;
            }
            let resealing = self
                .reseal_due(inbox, &mut pass, device, &due_reseals, &mut report)
                .await?;
            // The kept texts of the device go before the copies queued after them, in order.
            let moving = self
                .move_pending(inbox, &mut pass, device, &due_pending, &mut report)
                .await?;
            if moving || resealing == ResealEnd::Closed {
                continue;
            }
            let flushed = self
                .flush_after(resealing, inbox, &mut pass, device)
                .await?;
            report.sent += flushed.sent;
            report.failed += flushed.failed;
            report.dropped += flushed.dropped;
            report.still_queued += flushed.still_queued;
        }
        Ok(report)
    }

    /// The list of the contact of `card` fetched and stored as step 1 of a send does, with the
    /// directory connection it was fetched on and the stored contact. The stores of a revocation
    /// drop the copies of the revoked keys inside their transaction. The caller read the contact
    /// before this wait, so one that is gone after it was deleted.
    async fn refetch_contact(
        &self,
        used: &UseOfNetwork,
        card: &ContactCard,
        nodes: &CardNodes<'_>,
    ) -> Result<
        (
            DirectoryClient<<C as DirectoryConnector>::Node>,
            crate::contacts::StoredContact,
        ),
        SdkError,
    > {
        let (mut directory, peer, document) = self
            .resolve_at_answering_node(used.as_proto(), card, nodes, Some(used))
            .await?;
        let stored = self
            .store_fetched(&mut directory, &peer, &document, true, Some(used))
            .await;
        match stored {
            Ok(stored) => Ok((directory, stored.into_contact())),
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
            self.outbox.forgotten(address.as_str());
        }
        Ok(dropped)
    }

    /// [`Messenger::flush_address`] once the new seals of `device` ended as `resealing`. A new seal
    /// that failed holds no copy back that is sealed already, and the flush neither ends the wait
    /// that failure set nor starts its count again: else every resend would ask for the bundle at
    /// the shortest wait.
    async fn flush_after<N: DirectoryNode>(
        &self,
        resealing: ResealEnd,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        pass: &mut ResealPass<'_, N>,
        device: &RemoteDevice,
    ) -> Result<AddressFlush, SdkError> {
        if resealing != ResealEnd::Waits {
            return self.flush_address(inbox, pass, device).await;
        }
        let address = SessionRecordAddress::of(device)?;
        let now_ms = timestamp_ms(self.clock.as_ref())?;
        let network = pass.used.as_proto();
        let failures = self.outbox.failures(address.as_str(), network);
        let due_ms = self
            .outbox
            .due_at(address.as_str(), network, now_ms, u64::MAX);
        let flushed = self.flush_address(inbox, pass, device).await;
        self.outbox
            .failed(address.as_str(), network, failures, due_ms);
        flushed
    }

    /// Sends the copies of `device` in the drained network, in the order they were queued, until
    /// none is left to send or one stays queued. Each copy that is past its age limit ends as
    /// `Failed(Expired)` first, and is not counted (a resend ends the copies past the limit before
    /// it comes here); one that waits for the inbox, by what is known of the own mailboxes, is
    /// passed over and stays queued; the send gate runs before every send. A close of the handle
    /// ends it before the next copy.
    pub(super) async fn flush_address<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        pass: &mut ResealPass<'_, N>,
        device: &RemoteDevice,
    ) -> Result<AddressFlush, SdkError> {
        let address = SessionRecordAddress::of(device)?;
        let settings = self.profile.outbox_settings();
        let mut flush = AddressFlush::default();
        // One address holds at most `per_device` copies, so a flush that goes past that is
        // looking at a head whose end did not leave the queue: it stops instead of sending it
        // for ever.
        let mut point = self.closing.rows();
        for _ in 0..settings.per_device() {
            let stops = point.stops().await;
            let Some(copy) = self.profile.queue_head(&address, pass.mailboxes)? else {
                self.outbox.cleared(address.as_str(), pass.used.as_proto());
                return Ok(flush);
            };
            if stops {
                flush.still_queued += 1;
                return Ok(flush);
            }
            let now = self.profile.outbox_now()?;
            match self.profile.age_at_send(&copy, now, pass.mailboxes) {
                QueuedAge::Within => {}
                QueuedAge::WaitsForInbox => continue,
                QueuedAge::Ends => {
                    self.profile
                        .end_queued_copy(device, copy.id(), Trigger::AgeLimit)?;
                    continue;
                }
            }
            // A verified contact whose identity changed keeps its copies queued, not dropped.
            if self.profile.send_gate(device.account_id()).is_err() {
                flush.still_queued += 1;
                return Ok(flush);
            }
            match self
                .settle_withheld(inbox, pass.nodes, device, pass.used, &copy)
                .await?
            {
                Settled::NotWithheld => {}
                Settled::Gone(end) => {
                    flush.count(end);
                    continue;
                }
                Settled::Waits => {
                    self.wait_after_failure(
                        device,
                        pass.used.as_proto(),
                        timestamp_ms(self.clock.as_ref())?,
                    )?;
                    flush.still_queued += 1;
                    return Ok(flush);
                }
            }
            let attempt = self.send_copy(inbox, pass, device, &copy).await?;
            match attempt {
                Attempt::Put | Attempt::Intro => {
                    self.profile
                        .end_queued_copy(device, copy.id(), Trigger::NodeAccepted)?;
                    flush.count(if matches!(attempt, Attempt::Put) {
                        CopyEnd::TakenByPut
                    } else {
                        CopyEnd::TakenByIntro
                    });
                }
                Attempt::Refused => {
                    self.profile
                        .end_queued_copy(device, copy.id(), Trigger::CustodianRefused)?;
                    flush.count(CopyEnd::Failed);
                }
                Attempt::Dropped => flush.count(CopyEnd::Dropped),
                // The read of the own mailbox after a `DENIED` brought the acknowledgement of the
                // first copy: nothing waits.
                Attempt::Retry
                    if self.profile.queue_state(&address, copy.id())?
                        == Some(CoreState::Acknowledged) => {}
                Attempt::Retry => {
                    self.wait_after_failure(
                        device,
                        pass.used.as_proto(),
                        timestamp_ms(self.clock.as_ref())?,
                    )?;
                    flush.still_queued += 1;
                    return Ok(flush);
                }
                Attempt::LookAgain => {}
            }
        }
        Ok(flush)
    }

    /// Sets the wait of `device`'s address in `network` after one more failure: the backoff of the
    /// failures since nothing was left to send there, drawn from the hedged generator of the
    /// profile (ADR 0013 row 36).
    pub(super) fn wait_after_failure(
        &self,
        device: &RemoteDevice,
        network: &NetworkId,
        now_ms: u64,
    ) -> Result<(), SdkError> {
        let address = SessionRecordAddress::of(device)?;
        let failures = self.outbox.failures(address.as_str(), network);
        let wait_ms = self.profile.outbox_wait_ms(failures, self.clock.as_ref());
        self.outbox.failed(
            address.as_str(),
            network,
            failures.saturating_add(1),
            now_ms.saturating_add(wait_ms),
        );
        Ok(())
    }

    /// One attempt to send the stored `copy` of `device` by the route it was sealed for: a `Put`
    /// copy by the grant held now, an intro copy as `waiting_copy.rs` says.
    async fn send_copy<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        pass: &mut ResealPass<'_, N>,
        device: &RemoteDevice,
        copy: &QueuedCopy,
    ) -> Result<Attempt, SdkError> {
        match copy.route() {
            Route::Mailbox { .. } => self.put_copy(inbox, device, pass.used, copy).await,
            Route::Intro { custodian, .. } => {
                self.send_waiting_copy(inbox, pass, device, custodian, copy)
                    .await
            }
        }
    }

    /// A `Put` copy: into the mailbox of the grant this device holds for the contact's device,
    /// at the node that grant names (never a node of a card), with the recovery of a `DENIED`
    /// (read the own mailbox once, `Put` again when the grant changed). A copy sealed at the size
    /// of a put cannot go through the intro queue: with no grant held it stays queued until one
    /// takes it, and goes where the grant of that moment says, also after the node of the mailbox
    /// changed (ADR 0021 section 2.16.1). A copy whose grant is withheld never comes here: the
    /// flush settles it first (`withheld.rs`), also when this attempt had its grant refused.
    async fn put_copy(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        device: &RemoteDevice,
        used: &UseOfNetwork,
        copy: &QueuedCopy,
    ) -> Result<Attempt, SdkError> {
        let Some(grant) = self.profile.held_grant(device, used.as_proto())? else {
            return Ok(Attempt::Retry);
        };
        let outcome = self
            .put_with_recovery(inbox, device, used, &grant, copy.blob())
            .await?;
        attempt_of(&outcome)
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

    /// The states of the copies `ids` (the messages of one history page), each as
    /// [`Messenger::outbox_state`] gives it, in the order asked. One batched read serves the
    /// whole page, never one read for each message (ADR 0021 section 2.6.2, "How the caps and
    /// the delivery states are read"). A record that is not the copy of its message is the error
    /// of that message alone.
    ///
    /// At most 100 ids, the most a history page holds.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the profile cannot read the names of its records, and for more
    /// than 100 ids (nothing is read then).
    pub fn outbox_states(
        &self,
        ids: &[MessageId],
    ) -> Result<Vec<Result<Option<super::DeliveryState>, SdkError>>, SdkError> {
        let core_ids: Vec<_> = ids.iter().copied().map(MessageId::to_core).collect();
        Ok(self
            .profile
            .copy_states(&core_ids)?
            .into_iter()
            .map(|state| state.map(|state| state.map(super::DeliveryState::from_core)))
            .collect())
    }
}

/// The attempt a `Put` with the recovery of a `DENIED` came to: a refused grant counts as none from
/// now on, and any failure leaves the copy queued.
///
/// # Errors
/// [`SdkError::OwnDeviceRemoved`] for a removed device.
pub(super) fn attempt_of(outcome: &PutOutcome) -> Result<Attempt, SdkError> {
    match outcome {
        PutOutcome::Taken => Ok(Attempt::Put),
        PutOutcome::Failed(ended) if ended.ends_the_work() => Err(ended.clone()),
        PutOutcome::Denied => Ok(Attempt::LookAgain),
        PutOutcome::Failed(_) => Ok(Attempt::Retry),
    }
}

/// How a copy left the queue in a flush, so that each end is in one count of the report.
#[derive(Clone, Copy)]
pub(super) enum CopyEnd {
    /// The node of a grant took it.
    TakenByPut,
    /// An intro node took it.
    TakenByIntro,
    /// Nothing can take it: it ended as `Failed`.
    Failed,
    /// The history row of its text is gone: it ended as `Dropped`.
    Dropped,
}

/// What one `flush_address` did.
#[derive(Default)]
pub(super) struct AddressFlush {
    pub(super) sent: usize,
    pub(super) failed: usize,
    pub(super) dropped: usize,
    pub(super) still_queued: usize,
    /// Whether the last copy a node took went by a `Put`.
    pub(super) last_was_put: bool,
}

impl AddressFlush {
    /// Counts the head of the queue, which left it by `end`.
    const fn count(&mut self, end: CopyEnd) {
        match end {
            CopyEnd::TakenByPut | CopyEnd::TakenByIntro => {
                self.sent += 1;
                self.last_was_put = matches!(end, CopyEnd::TakenByPut);
            }
            CopyEnd::Failed => self.failed += 1,
            CopyEnd::Dropped => self.dropped += 1,
        }
    }
}
