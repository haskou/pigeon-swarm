// SPDX-License-Identifier: AGPL-3.0-only
//! The new seal of a copy a node took and nothing acknowledged (ADR 0021 section 2.6.2,
//! "Re-seal"), run inside [`Messenger::resend_queued`](crate::Messenger::resend_queued).
//!
//! The pass has two parts. [`Messenger::settle_awaiting`] reads only the profile, before any node
//! but the own mailbox node is asked: it applies `pigeon_core::outbox::reseal::verdict` to each
//! copy awaiting its acknowledgement, ends the ones the rules end (a holder that changed, a text
//! that is gone, a message past its age limit, a re-sealed round that nothing answered) and
//! returns the ones that are due. A copy whose acknowledgement may still wait in an own mailbox
//! keeps its state (`inbox_first.rs`). [`Messenger::reseal_due`] then seals each due copy again,
//! after the list of the contact was fetched and its dropped keys were removed: the queued room is
//! checked, the text is read from its history row, and the copy takes the route of a fresh send of
//! the device, which queues it, in the transaction of its session row, as the one re-seal. Only the
//! copies of the drained network are sealed again; one of another network can end here, by rules
//! that ask no node, and otherwise waits for the drain of its own.
//!
//! A new seal never goes on the session state of the first one: the contact may have deleted that
//! state, and nothing says so. When it is still the current state, the seal starts a new one from
//! a fetched bundle (`device_send/rounds.rs`); the copies after it, in the order their texts were
//! written, use the state it started. A failure of any step before the commit leaves the copy
//! awaiting its acknowledgement for the next resend, and ends the new seals of the device for this
//! pass: each of the others would ask for the same bundle, and a later text would go first. There
//! is no seal on the old state instead.
//!
//! A copy that a new session state made due early (`OutboxSettings::is_due_early`) and that finds no
//! room in the outbox stays awaiting, where one whose own wait has passed fails.
//!
//! The text of a copy is read for one copy at a time and dropped with it.

use std::collections::{BTreeMap, btree_map::Entry};

use pigeon_core::{
    outbox::{
        MessageId as CoreMessageId,
        inbox_read::{OwnMailboxes, waits_for_inbox},
        reseal::{Gate, HistoryRow, ResealFacts, ResealVerdict, verdict},
        state::{Admission, DeliveryState as CoreState, DropReason, Round, Trigger, Unconfirmed},
    },
    time::seconds_of,
};
use pigeon_crypto::{
    account::AccountId, identity_records::device_list::RemoteDevice,
    session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::outbox::StateBaseKey;

use super::{CardNodes, Content, Delivery, Target, report::ResendReport, routes::CopyTrail};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    messenger::{Messenger, Receiver, timestamp_ms},
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
    profile::UseOfNetwork,
};

/// What one resend pass seals with: its directory connection, the nodes of the card, the network of
/// the send and what is known of the own mailboxes.
pub(super) struct ResealPass<'p, N: DirectoryNode> {
    pub(super) directory: &'p mut DirectoryClient<N>,
    pub(super) nodes: &'p CardNodes<'p>,
    pub(super) used: &'p UseOfNetwork,
    pub(super) mailboxes: &'p OwnMailboxes,
}

/// A copy awaiting its acknowledgement that the local rules let seal again.
pub(super) struct DueReseal {
    address: SessionRecordAddress,
    id: CoreMessageId,
    history_index: u64,
    written_at: u64,
    /// The session state of its first seal.
    state: StateBaseKey,
    /// It is due before its own wait has passed: with no room it stays awaiting.
    early: bool,
}

/// How the new seals of one device ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ResealEnd {
    /// Every copy had its turn.
    Done,
    /// A new seal failed before its commit, the outbox had no room for it at the commit, or it had
    /// none for a copy that is due early: the address waits now.
    Waits,
    /// A close of the handle ended the pass before the next copy.
    Closed,
}

/// What one new seal came to, for the copies after it.
enum Resealed {
    /// The next copy has its turn.
    Next,
    /// The address waits: no later copy is sealed in this pass.
    Last,
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// Applies the local rules of the re-seal to every copy awaiting its acknowledgement under
    /// the address of one of `holders`, the active holders of the stored contact `peer`, and ends
    /// the ones they end. Copies under any other address of the account are dropped first: a copy
    /// is never sent to a new holder of its device id. A copy that `mailboxes` does not prove
    /// unanswered stays and is counted. Reads the profile only, and each row of the conversation
    /// once, however many devices hold a copy of its text. Returns the copies of the drained
    /// network that are due for a new seal, and passes over those of another; a close of the handle
    /// ends it before the next due copy, which stays as it is.
    pub(super) async fn settle_awaiting(
        &self,
        peer: &AccountId,
        holders: &[RemoteDevice],
        mailboxes: &OwnMailboxes,
        report: &mut ResendReport,
    ) -> Result<Vec<DueReseal>, SdkError> {
        let settings = self.profile.outbox_settings();
        let now = self.profile.outbox_now()?;
        let addresses = holders
            .iter()
            .map(SessionRecordAddress::of)
            .collect::<Result<Vec<_>, _>>()?;
        report.dropped += self.profile.drop_outside(peer, &addresses)?;
        let gate = match self.profile.send_gate(peer) {
            Ok(_) => Gate::Open,
            Err(SdkError::VerifiedIdentityChanged) => Gate::Closed,
            Err(other) => return Err(other),
        };
        let mut due = Vec::new();
        // What the row of each history index said, for the other copies of the same text; never
        // the text.
        let mut rows = BTreeMap::new();
        let mut point = self.closing.rows();
        for (device, address) in holders.iter().zip(&addresses) {
            for record in self.profile.due_copies(address, now)? {
                if point.stops().await {
                    return Ok(due);
                }
                let history_index = record.attempt().history_index();
                let history = match rows.entry(history_index) {
                    Entry::Occupied(known) => *known.get(),
                    Entry::Vacant(row) => *row.insert(self.history_row(peer, history_index)?),
                };
                let facts = ResealFacts {
                    round: record.round(),
                    wait: record.wait(),
                    now,
                    history,
                    gate,
                };
                let id = *record.id();
                let verdict = verdict(&settings, &facts);
                let network = record.network();
                if verdict == ResealVerdict::Reseal && !mailboxes.drains(network) {
                    continue;
                }
                if waits_for_inbox(&settings, verdict, network, record.wait(), now, mailboxes) {
                    report.waiting_for_inbox += 1;
                    continue;
                }
                match verdict {
                    ResealVerdict::NotDue | ResealVerdict::WaitForGate => {}
                    ResealVerdict::Drop(reason) => self.drop_copy(device, &id, reason, report)?,
                    ResealVerdict::Expire => {
                        self.profile
                            .end_queued_copy(device, &id, Trigger::AgeLimit)?;
                        report.failed += 1;
                    }
                    ResealVerdict::GiveUp => {
                        if let HistoryRow::Written { written_at } = history {
                            self.fail_unconfirmed(device, peer, &id, written_at, report)?;
                        }
                    }
                    ResealVerdict::Reseal => {
                        if let HistoryRow::Written { written_at } = history {
                            due.push(DueReseal {
                                address: address.clone(),
                                id,
                                history_index,
                                written_at,
                                state: record.state(),
                                early: settings.is_due_early(record.round(), record.wait(), now),
                            });
                        }
                    }
                }
            }
        }
        Ok(due)
    }

    /// Whether the row `index` of the conversation with `peer` still holds a sent text, and when
    /// it was written. The text it read is dropped here.
    fn history_row(&self, peer: &AccountId, index: u64) -> Result<HistoryRow, SdkError> {
        Ok(match self.profile.sent_message(peer, index)? {
            Some(message) => HistoryRow::Written {
                written_at: seconds_of(message.time_ms()),
            },
            None => HistoryRow::Gone,
        })
    }

    /// Ends the copy `id` of `device` as `Dropped` for `reason` and counts it in `report`.
    pub(super) fn drop_copy(
        &self,
        device: &RemoteDevice,
        id: &CoreMessageId,
        reason: DropReason,
        report: &mut ResendReport,
    ) -> Result<(), SdkError> {
        self.profile
            .end_queued_copy(device, id, Trigger::Dropped(reason))?;
        report.dropped += 1;
        Ok(())
    }

    /// Ends the copy `id` of `device` as `Failed` with the reason the grants of `peer` give: the
    /// receiver accepted the sender at some point (`Unacknowledged`) or never answered
    /// (`Unanswered`). A store that cannot say leaves the copy awaiting, counted as undecided,
    /// never read as "no grant", until the text written at `written_at` is past the lifetime of
    /// any copy of it: then the copy ends as `Unacknowledged`, the label that claims nothing
    /// about the receiver, without the read.
    fn fail_unconfirmed(
        &self,
        device: &RemoteDevice,
        peer: &AccountId,
        id: &CoreMessageId,
        written_at: u64,
        report: &mut ResendReport,
    ) -> Result<(), SdkError> {
        let reason = match self.profile.sweep_and_check_grants_of(peer) {
            Ok(holds) => Unconfirmed::of_grant(holds),
            Err(_)
                if self
                    .profile
                    .outbox_settings()
                    .is_past_lifetime(written_at, self.profile.outbox_now()?) =>
            {
                Unconfirmed::Unacknowledged
            }
            Err(_) => {
                report.undecided += 1;
                return Ok(());
            }
        };
        self.profile
            .end_queued_copy(device, id, Trigger::Unconfirmed(reason))?;
        report.failed += 1;
        Ok(())
    }

    /// Seals again, once, each copy of `due` that awaits under the address of `device`, over the
    /// route of a fresh send (module documentation). The caller sends the copies the seal queued
    /// behind older ones with the rest of the queue of the device.
    ///
    /// The first new seal that fails before its commit, the first one the caps of the outbox refuse
    /// at the commit, and the first copy due early that finds no room end the pass of the device:
    /// the copies left stay awaiting, as they do when the handle closes.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] and the errors of the store the profile cannot read.
    pub(super) async fn reseal_due<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        pass: &mut ResealPass<'_, N>,
        device: &RemoteDevice,
        due: &[DueReseal],
        report: &mut ResendReport,
    ) -> Result<ResealEnd, SdkError> {
        let ResealPass {
            directory,
            nodes,
            used,
            mailboxes,
        } = pass;
        let network = used.as_proto();
        let address = SessionRecordAddress::of(device)?;
        let peer = device.account_id();
        let mut point = self.closing.rows();
        for copy in due.iter().filter(|copy| copy.address == address) {
            if point.stops().await {
                return Ok(ResealEnd::Closed);
            }
            // A holder the fetched list changed, or a revoked key, ended the copy meanwhile.
            let state = self.profile.queue_state(&address, &copy.id)?;
            if state != Some(CoreState::AwaitingAck(Round::First)) {
                continue;
            }
            match self
                .profile
                .check_outbox_room(device, Admission::Continuation)
            {
                Ok(()) => {}
                Err(SdkError::OutboxFull(_)) if copy.early => {
                    self.wait_after_failure(device, network, timestamp_ms(self.clock.as_ref())?)?;
                    return Ok(ResealEnd::Waits);
                }
                Err(SdkError::OutboxFull(_)) => {
                    self.fail_unconfirmed(device, peer, &copy.id, copy.written_at, report)?;
                    continue;
                }
                Err(other) => return Err(other),
            }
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
                content: Content::Reseal {
                    text: text.as_slice(),
                    id: copy.id,
                    history_index: copy.history_index,
                    sent_ms,
                    silent: Some(copy.state),
                },
            };
            let mut trail = CopyTrail::default();
            let sealed = self
                .route_device(inbox, directory, nodes, &target, mailboxes, &mut trail)
                .await;
            match self.count_resealed(device, copy, network, &sealed, report)? {
                Resealed::Next => {}
                Resealed::Last => return Ok(ResealEnd::Waits),
            }
        }
        Ok(ResealEnd::Done)
    }

    /// What one new seal came to, in the counts of the report. A queued room that filled between
    /// the check and the commit ended the seal with nothing written: the copy fails, unless it is
    /// due early. Any other refusal before the commit leaves the copy awaiting. After both the
    /// address waits, for the seal may have cost a bundle.
    fn count_resealed(
        &self,
        device: &RemoteDevice,
        copy: &DueReseal,
        network: &NetworkId,
        sealed: &Result<Delivery, SdkError>,
        report: &mut ResendReport,
    ) -> Result<Resealed, SdkError> {
        let address_waits = match sealed {
            Ok(Delivery::Put | Delivery::Intro) => {
                report.sent += 1;
                false
            }
            Ok(Delivery::Unreachable(_)) => {
                report.failed += 1;
                false
            }
            // The copy is queued under its own id: the flush of the address that follows tries it
            // and counts the address when it stays.
            Ok(Delivery::Queued) => false,
            // Nothing was committed (no intro node was reached, one refused the fetch of the
            // bundle, a seal step failed): the copy stays awaiting. A copy the seal did queue is
            // the flush's.
            Ok(Delivery::Failed(_)) => {
                self.profile.queue_state(&copy.address, &copy.id)?
                    == Some(CoreState::AwaitingAck(Round::First))
            }
            Err(SdkError::OutboxFull(_)) if !copy.early => {
                let peer = device.account_id();
                self.fail_unconfirmed(device, peer, &copy.id, copy.written_at, report)?;
                true
            }
            Err(ended) if ended.ends_the_work() => return Err(ended.clone()),
            Err(_) => true,
        };
        if !address_waits {
            return Ok(Resealed::Next);
        }
        self.wait_after_failure(device, network, timestamp_ms(self.clock.as_ref())?)?;
        Ok(Resealed::Last)
    }
}

#[cfg(test)]
mod tests;
