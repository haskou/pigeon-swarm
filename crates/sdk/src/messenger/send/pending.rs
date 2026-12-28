// SPDX-License-Identifier: AGPL-3.0-only
//! The text kept until its keys arrive (ADR 0021 section 2.6.2, "Pending"): which send failures
//! keep it, the order of a device's texts, and the pass of [`Messenger::resend_queued`] that seals
//! a kept text once a node serves its keys.
//!
//! A send keeps a text when it could seal nothing for a device and the cause is the wire
//! ([`keepable`]); it never keeps a text whose failure says the text could never go (a record that
//! does not verify, a device that is not active, a full outbox). A front end with no open inbox
//! keeps an unsent text with no send ([`Messenger::keep_text`]). The pass applies
//! `pigeon_core::outbox::pending::verdict` to each kept text before any node is asked, then seals
//! each text that may move by the route of a fresh send of its device: the copy is queued under
//! the id of the kept text, in the transaction of its session row, which deletes the kept text.
//! A text that cannot be sealed now stays kept, and no later text of its device moves before it.
//!
//! The text of a kept message is read for one message at a time and dropped with it.

use std::{collections::HashSet, slice};

use pigeon_core::outbox::{
    MessageId as CoreMessageId,
    inbox_read::OwnMailboxes,
    pending::{Gate, HistoryRow, PendingFacts, PendingVerdict, verdict},
    state::{Admission, DeliveryState as CoreState, DropReason, Trigger},
};
use pigeon_crypto::{
    account::AccountId, identity_records::device_list::RemoteDevice,
    session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::outbox::PendingCopy;

use super::{
    CardNodes, Content, Delivery, QueuedCopyRef, ReadUnsent, SendReport, Target,
    copies::{HistoryRowId, MessageId},
    report::{KeptText, ResendReport},
    reseal::ResealPass,
    routes::{CopyTrail, Routed},
};
use crate::{
    contact_card::ContactCard,
    directory::DirectoryClient,
    error::{NotKept, SdkError},
    identifiers::DeviceId as SdkDeviceId,
    mailbox_vault::MailboxVault as _,
    messenger::{Messenger, Receiver, timestamp_ms},
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
    profile::{Keep, KeptCopy, Recipients, UseOfNetwork},
};

/// Whether a send that failed with `error` before it committed anything for a device may keep its
/// text for later: only a failure of the wire (no node answered, a fetch failed) or a record of
/// the session that no fetched list confirmed yet. A failure that says the text can never go to
/// this device, or that the profile cannot take it, is the error of the send.
pub(super) fn keepable(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Transport(_) | SdkError::SessionNotConfirmed
    )
}

/// What the history says of a kept text: its row exists when its index is in `written`, and an
/// index that is not there is a text that is gone, never one that is present.
fn history_row_of(written: &HashSet<u64>, copy: &PendingCopy) -> HistoryRow {
    if written.contains(&copy.history_index()) {
        HistoryRow::Written {
            written_at: copy.enqueued_at(),
        }
    } else {
        HistoryRow::Gone
    }
}

/// The indexes of `indexes` for which `is_written` says yes, asking once for each distinct index.
fn written_among(
    indexes: impl Iterator<Item = u64>,
    mut is_written: impl FnMut(u64) -> Result<bool, SdkError>,
) -> Result<HashSet<u64>, SdkError> {
    let mut asked = HashSet::new();
    let mut written = HashSet::new();
    for index in indexes {
        if asked.insert(index) && is_written(index)? {
            written.insert(index);
        }
    }
    Ok(written)
}

/// A kept text the local rules let move now.
pub(super) struct DuePending {
    address: SessionRecordAddress,
    id: CoreMessageId,
    history_index: u64,
    enqueued_at: u64,
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// Refuses the send or the drain of a removed device and, in the same call, ends every kept
    /// text, queued copy and copy awaiting its acknowledgement of the profile as what this device
    /// knows of it, in one transaction: a removed device can never send them. The history rows
    /// stay. A wipe that fails leaves the rows for the next call, and the refusal stands.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`], and the errors of reading the observed set.
    pub(super) fn refuse_when_removed_dropping(&self) -> Result<(), SdkError> {
        match self.profile.refuse_when_removed() {
            Ok(_) => Ok(()),
            Err(SdkError::OwnDeviceRemoved) => {
                if let Err(error) = self.profile.drop_every_copy_of_removed_device() {
                    tracing::warn!(%error, "the copies of a removed device were not dropped");
                }
                Err(SdkError::OwnDeviceRemoved)
            }
            Err(other) => Err(other),
        }
    }

    /// The end of a send of a text that failed with `error` before any device was routed (the
    /// account could not be resolved, or its list not fetched): keeps the text for every active
    /// device of the stored contact of the card and reports each as [`Delivery::Queued`], or
    /// returns `error` when nothing may be kept ([`keepable`], a text only, and what
    /// `Profile::keep_pending` refuses). An account that was never accepted, an open message
    /// request included, keeps nothing: its text would go later without the checks of an
    /// acceptance.
    ///
    /// # Errors
    /// `error`; [`SdkError::OwnDeviceRemoved`] when this device was removed from its account;
    /// [`SdkError::OutboxFull`] and [`SdkError::HistoryWrite`] for a keep a cap refuses;
    /// [`SdkError::Store`].
    pub(super) fn keep_after_step_one(
        &self,
        card: &ContactCard,
        used: &UseOfNetwork,
        content: &Content<'_>,
        error: SdkError,
    ) -> Result<SendReport, SdkError> {
        let Content::Text { text, row } = content else {
            return Err(error);
        };
        if !keepable(&error) {
            return Err(error);
        }
        let Some(peer) = self.profile.held_contact_account_crypto(card)? else {
            return Err(error);
        };
        let keep = Keep { text, row, used };
        let Ok(kept) = self
            .profile
            .keep_pending(&peer, &Recipients::Every, &keep)?
        else {
            return Err(error);
        };
        Ok(Self::report_of_kept(
            kept,
            HistoryRowId::from_core(*row.id()),
        ))
    }

    /// Keeps `unsent`, a text for `account`, for every active device of the contact with no send:
    /// for a front end that has no receiver of its network. It reads and writes the profile alone.
    /// The caller made sure that no receiver of the network is live, because a send checks more:
    /// the list just served and the warning of a changed identity.
    ///
    /// # Errors
    /// In the order they are asked: [`SdkError::OwnDeviceRemoved`]; [`SdkError::NotKept`] with
    /// `NoInbox`; what `Profile::keep_pending` refuses and its errors. The unsent text is there as
    /// it was after each.
    pub(crate) fn keep_text(
        &self,
        account: &AccountId,
        unsent: &ReadUnsent,
    ) -> Result<KeptText, SdkError> {
        self.refuse_when_removed_dropping()?;
        let network = unsent.network();
        self.profile.refuse_ended_use(network)?;
        if !self.profile.inbox_is_registered(network.as_proto())? {
            return Err(NotKept::NoInbox.into());
        }
        let used = self.profile.use_of(network)?;
        let row = self.profile.sent_row_of_unsent(unsent.row);
        let keep = Keep {
            text: &unsent.text,
            row: &row,
            used: &used,
        };
        let _ = self
            .profile
            .keep_pending(account, &Recipients::Every, &keep)??;
        Ok(KeptText::of(HistoryRowId::from_core(unsent.row)))
    }

    /// The report of a send that kept its text for every device in `kept`.
    fn report_of_kept(kept: Vec<KeptCopy>, row: HistoryRowId) -> SendReport {
        let copies = kept
            .iter()
            .map(|copy| QueuedCopyRef {
                device: SdkDeviceId::from_crypto(copy.device),
                id: MessageId::from_core(copy.id),
            })
            .collect();
        let devices = kept
            .into_iter()
            .map(|copy| (copy.device, Delivery::Queued))
            .collect();
        SendReport::new(devices, copies, Some(row), false)
    }

    /// The route of one device of a send of a text, in the order of the device's texts in the
    /// network of the send: a text kept for the device in it goes first (the pass below moves it on
    /// the answer this send already has), and a text that finds one still kept is kept behind it. A
    /// route that fails before anything is committed keeps the text for this device when the
    /// failure is [`keepable`].
    pub(super) async fn route_in_order<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
    ) -> Routed {
        if !matches!(target.content, Content::Text { .. }) {
            return self.route(inbox, directory, nodes, target).await;
        }
        let device = match self.active_holder(target) {
            Ok(device) => device,
            Err(error) => return Routed::failed(error),
        };
        match self
            .move_kept_ahead(inbox, directory, nodes, target, &device)
            .await
        {
            Ok(false) => {}
            Ok(true) => {
                if let Some(kept) = self.keep_for_device(target, &device) {
                    return kept;
                }
            }
            Err(error) => return Routed::failed(error),
        }
        let routed = self.route(inbox, directory, nodes, target).await;
        let failed = match (&routed.delivery, routed.copy) {
            (Delivery::Failed(error), None) => keepable(error),
            _ => false,
        };
        if failed && let Some(kept) = self.keep_for_device(target, &device) {
            return kept;
        }
        routed
    }

    /// The text of `target` kept for `device`, reported as a queued copy; `None` when nothing may
    /// be kept (`Profile::keep_pending` refuses it), and the failed result of a keep that a cap
    /// refuses or that finds this device removed from its account.
    fn keep_for_device(&self, target: &Target<'_>, device: &RemoteDevice) -> Option<Routed> {
        let Content::Text { text, row } = &target.content else {
            return None;
        };
        let keep = Keep {
            text,
            row,
            used: target.used,
        };
        match self
            .profile
            .keep_pending(target.peer, &Recipients::One(device), &keep)
        {
            Ok(Ok(kept)) => kept.first().map(|copy| Routed {
                delivery: Delivery::Queued,
                copy: Some(MessageId::from_core(copy.id)),
            }),
            Ok(Err(_)) => None,
            Err(error) => Some(Routed::failed(error)),
        }
    }

    /// Moves the texts kept for `device` in the network of `target` that may move now, then says
    /// whether any of them is still kept: a text of the same device and network must not be sealed
    /// before them. The ones kept in another network hold nothing back and are not moved.
    async fn move_kept_ahead<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        directory: &mut DirectoryClient<N>,
        nodes: &CardNodes<'_>,
        target: &Target<'_>,
        device: &RemoteDevice,
    ) -> Result<bool, SdkError> {
        let address = SessionRecordAddress::of(device)?;
        if !self.keeps_in(&address, target.used.as_proto())? {
            return Ok(false);
        }
        let mut report = ResendReport::default();
        let due = self
            .settle_pending(
                target.peer,
                slice::from_ref(device),
                target.used.as_proto(),
                &mut report,
            )
            .await?;
        let mut pass = ResealPass {
            directory,
            nodes,
            used: target.used,
            mailboxes: &OwnMailboxes::unread(target.used.as_proto().as_bytes()),
        };
        self.move_pending(inbox, &mut pass, device, &due, &mut report)
            .await?;
        self.keeps_in(&address, target.used.as_proto())
    }

    /// Whether a text of `network` is kept under exactly `address`.
    fn keeps_in(
        &self,
        address: &SessionRecordAddress,
        network: &NetworkId,
    ) -> Result<bool, SdkError> {
        let kept = self.profile.pending_copies(address)?;
        Ok(kept.iter().any(|copy| copy.network() == network.as_bytes()))
    }

    /// Applies the local rules of a kept text to every one kept under the address of one of
    /// `holders` (active holders of the stored contact `peer`) and ends the ones they end: a text
    /// that is gone, a text past its age limit. Reads the profile only. Returns the texts of
    /// `network` that may move; one the send gate holds back stays kept and counts as still queued,
    /// and one of another network stays kept for the drain of its own. A close of the handle ends
    /// it before the next text, which stays kept.
    pub(super) async fn settle_pending(
        &self,
        peer: &AccountId,
        holders: &[RemoteDevice],
        network: &NetworkId,
        report: &mut ResendReport,
    ) -> Result<Vec<DuePending>, SdkError> {
        let settings = self.profile.outbox_settings();
        let now = self.profile.outbox_now()?;
        let gate = match self.profile.send_gate(peer) {
            Ok(gate) if !gate.warns() => Gate::Open,
            Ok(_) | Err(SdkError::VerifiedIdentityChanged) => Gate::Closed,
            Err(other) => return Err(other),
        };
        let mut kept = Vec::with_capacity(holders.len());
        for device in holders {
            let address = SessionRecordAddress::of(device)?;
            let copies = self.profile.pending_copies(&address)?;
            kept.push((device, address, copies));
        }
        let written = self.written_indexes(peer, kept.iter().flat_map(|(_, _, copies)| copies))?;
        let mut due = Vec::new();
        let mut point = self.closing.rows();
        for (device, address, copies) in kept {
            for copy in copies {
                if point.stops().await {
                    return Ok(due);
                }
                let history = history_row_of(&written, &copy);
                let facts = PendingFacts { now, history, gate };
                let drained = copy.network() == network.as_bytes();
                match verdict(&settings, &facts) {
                    PendingVerdict::Move | PendingVerdict::Stay if !drained => {}
                    PendingVerdict::Move => due.push(DuePending {
                        address: address.clone(),
                        id: *copy.id(),
                        history_index: copy.history_index(),
                        enqueued_at: copy.enqueued_at(),
                    }),
                    PendingVerdict::Expire => {
                        self.profile
                            .end_queued_copy(device, copy.id(), Trigger::AgeLimit)?;
                        report.failed += 1;
                    }
                    PendingVerdict::Drop(reason) => {
                        self.drop_copy(device, copy.id(), reason, report)?;
                    }
                    PendingVerdict::Stay => report.still_queued += 1,
                }
            }
        }
        Ok(due)
    }

    /// The history indexes of `kept` whose row is a sent text of `peer`, each read once however
    /// many devices keep the text: a contact with many devices keeps one row for each of them,
    /// and a long text is read in full.
    fn written_indexes<'copy>(
        &self,
        peer: &AccountId,
        kept: impl Iterator<Item = &'copy PendingCopy>,
    ) -> Result<HashSet<u64>, SdkError> {
        written_among(kept.map(PendingCopy::history_index), |index| {
            Ok(self.profile.sent_message(peer, index)?.is_some())
        })
    }

    /// Seals, once each and in order, the texts of `due` kept under the address of `device`, over
    /// the route of a fresh send, queuing each as a copy in the transaction of its session row.
    /// The caller sends the copies the seal queued behind older ones with the rest of the queue
    /// of the device.
    ///
    /// A text that cannot be sealed now (no node answered, a record not confirmed, a cap of the
    /// queue is full) stays kept, the address waits, and the texts behind it stay kept too.
    /// Returns whether that happened: the flush of the address that follows would clear the
    /// wait, so the caller skips it. A close of the handle ends the pass the same way before the
    /// next text, and never as an error: a new text of a send behind it would be lost.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] and the errors of the store the profile cannot read.
    pub(super) async fn move_pending<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        pass: &mut ResealPass<'_, N>,
        device: &RemoteDevice,
        due: &[DuePending],
        report: &mut ResendReport,
    ) -> Result<bool, SdkError> {
        let ResealPass {
            directory,
            nodes,
            used,
            mailboxes,
        } = pass;
        let network = used.as_proto();
        let address = SessionRecordAddress::of(device)?;
        let peer = device.account_id();
        let mine: Vec<&DuePending> = due.iter().filter(|copy| copy.address == address).collect();
        let mut point = self.closing.rows();
        for (done, copy) in mine.iter().enumerate() {
            if point.stops().await {
                return self.leave_kept(device, network, mine.len() - done, report);
            }
            if self.profile.queue_state(&address, &copy.id)? != Some(CoreState::Pending) {
                continue;
            }
            // Before any fetch or seal: the awaiting caps are names only.
            let room = self.profile.check_outbox_room(device, Admission::Kept);
            let stays = match room {
                Ok(()) => {
                    let Some(message) = self.profile.sent_message(peer, copy.history_index)? else {
                        self.drop_copy(device, &copy.id, DropReason::HistoryGone, report)?;
                        continue;
                    };
                    let sent_ms = message.time_ms();
                    let text = message.into_text();
                    let target = Target {
                        peer,
                        device_id: device.device_id(),
                        used,
                        content: Content::Kept {
                            text: text.as_slice(),
                            id: copy.id,
                            history_index: copy.history_index,
                            enqueued_at: copy.enqueued_at,
                            sent_ms,
                        },
                    };
                    let mut trail = CopyTrail::default();
                    let moved = self
                        .route_device(inbox, directory, nodes, &target, mailboxes, &mut trail)
                        .await;
                    self.count_moved(&address, copy, &moved, report)?
                }
                Err(SdkError::OutboxFull(_)) => true,
                Err(other) => return Err(other),
            };
            if stays {
                return self.leave_kept(device, network, mine.len() - done, report);
            }
        }
        Ok(false)
    }

    /// The end of a pass that leaves `left` texts of `device` kept: they are counted and the
    /// address waits in `network`. The answer of [`Messenger::move_pending`] then.
    fn leave_kept(
        &self,
        device: &RemoteDevice,
        network: &NetworkId,
        left: usize,
        report: &mut ResendReport,
    ) -> Result<bool, SdkError> {
        report.still_queued += left;
        self.wait_after_failure(device, network, timestamp_ms(self.clock.as_ref())?)?;
        Ok(true)
    }

    /// What one move of a kept text came to, in the counts of the report. Returns whether the
    /// text is still kept: nothing was committed for it, whatever the route said. A text the
    /// seal queued is the flush's, which sends it and counts the address when it stays.
    fn count_moved(
        &self,
        address: &SessionRecordAddress,
        copy: &DuePending,
        moved: &Result<Delivery, SdkError>,
        report: &mut ResendReport,
    ) -> Result<bool, SdkError> {
        match moved {
            Ok(Delivery::Put | Delivery::Intro) => {
                report.sent += 1;
                return Ok(false);
            }
            Ok(Delivery::Unreachable(_)) => {
                report.failed += 1;
                return Ok(false);
            }
            Err(ended) if ended.ends_the_work() => return Err(ended.clone()),
            Ok(Delivery::Queued | Delivery::Failed(_)) | Err(_) => {}
        }
        Ok(self.profile.queue_state(address, &copy.id)? == Some(CoreState::Pending))
    }
}

#[cfg(test)]
mod tests;
