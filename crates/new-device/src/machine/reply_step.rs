// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of the new device (ADR 0025 section 2.8.4, "The reply", after R3
//! of ADR 0011 section 2.6 and the order N7 of section 2.8.3). The order of
//! [`Machine::send_reply`], where the new device first leaves the memory-only
//! phase with something of its own, is the rule (ADR 0025 section 2.8.9):
//! 0. a cancel wipes everything first, and again before the put;
//! 1. the hard cap and the cut-off ([`REPLY_DEADLINE`]): a later reply is not
//!    sent and the linking is wiped;
//! 2. no local confirmation, nothing happens ([`LinkingError::NotConfirmed`]);
//! 3. R3: every node of the rotation is asked once for the `DeviceList` (a
//!    cancel or the cut-off ends the rotation early) and `pigeon-crypto`
//!    decides on all the answers: if the sender is no longer its active holder
//!    the linking is wiped before anything is made, and if nothing confirms (a
//!    fork, a node that did not answer) the reply may be tried again until the
//!    cut-off. The newest version R3 verified is the floor of the wait;
//! 4. the keys are made through the [`SeedDraft`](crate::draft::SeedDraft) port
//!    and the mailboxes are registered at its own node (`register_retry`);
//! 5. the reply is sealed on the temporary session, which then ends, and put in
//!    the mailbox of the existing device; cut-off and cancel are checked a last
//!    time in [`ReplyContext::put_reply`], right before the `Put`.

pub(super) mod register_retry;

use std::time::Duration;

use pigeon_crypto::session::send_ready::R3Outcome;

use self::register_retry::{RegisterOutcome, register_reply_mailboxes};
use super::{Held, Machine, ReplyContext, Stage, WipeReason, wait::Waiting};
use crate::{
    draft::{NewDeviceDraft, NodeAddresses, draft_off_the_worker},
    error::LinkingError,
    invitation::InvitationPort,
    provisioning::{AcceptRounds, ProvisioningPort},
    reply::{DeviceListSource, ReplyConnector, ReplyNode, RetryDelays},
    rotation::NodeRotation,
    timers::{LISTING_FETCH_INTERVAL, NEW_DEVICE_WAIT, REPLY_DEADLINE},
    wall_clock::now_ms,
};

/// What `send_reply` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyOutcome {
    /// The reply is in the existing device's mailbox; the device waits for its
    /// listing ([`Machine::wait`]).
    Sent,
    /// The reply was not sent and everything was wiped, for this reason.
    Wiped(WipeReason),
}

/// What [`ReplyContext::put_reply`] did.
pub enum PutOutcome {
    /// The `Put` was accepted by the node.
    Put,
    /// The cancel, the hard cap or the reply cut-off came first (checked after
    /// the dial); nothing was put.
    CutOff(WipeReason),
}

/// What the steps of the reply decided.
enum Step {
    Sent { rotation: NodeRotation },
    Wipe(WipeReason),
}

/// The ports the steps of a reply talk through, borrowed for one call.
struct Wires<'a, X, R, L> {
    port: &'a X,
    reply: &'a R,
    source: &'a L,
}

/// Whether a reply sent after `elapsed` since the acceptance is too late: more
/// than [`REPLY_DEADLINE`]. Exactly the deadline is still in time.
pub(super) const fn reply_is_late(elapsed: Duration) -> bool {
    elapsed.as_nanos() > REPLY_DEADLINE.as_nanos()
}

impl<I, A, X, P, D> Machine<I, A, X, P, D>
where
    I: InvitationPort,
    A: AcceptRounds<P>,
    D: NewDeviceDraft,
    P: Send + Sync,
{
    /// Sends the one reply. See the module documentation for the order.
    ///
    /// `reply` opens the connections of the reply, `source` reads the
    /// `DeviceList`, `drafter` is handed to the seed port to make the keys, and
    /// `schedule` is the wait between the sends of a `Register` that got no
    /// answer.
    ///
    /// A failure that can be retried (a node that does not answer, no usable
    /// `DeviceList` yet) leaves the linking accepted, with the sealed reply kept
    /// once it exists, so calling again sends the same message.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when no provisioning is accepted
    /// or the reply was sent; [`LinkingError::NotConfirmed`] before the local
    /// confirmation; [`LinkingError::NewDeviceKeys`],
    /// [`LinkingError::MailboxRegistrationRefused`],
    /// [`LinkingError::DeviceListUnavailable`],
    /// [`LinkingError::NoGrantForTheInitiator`], [`LinkingError::Transport`]
    /// and the reply errors for the step that failed.
    pub async fn send_reply<R, L, Dr, S>(
        &mut self,
        reply: &R,
        source: &L,
        drafter: &Dr,
        nodes: &NodeAddresses,
        schedule: S,
    ) -> Result<ReplyOutcome, LinkingError>
    where
        R: ReplyConnector<P, Draft = D>,
        L: DeviceListSource<P>,
        Dr: ?Sized + Sync,
        X: ProvisioningPort<P, Dr, Draft = D, Grants = R::Grants>,
        S: RetryDelays,
    {
        let stage = std::mem::replace(&mut self.stage, Stage::Over);
        let Stage::Accepted(mut held) = stage else {
            self.stage = stage;
            return Err(LinkingError::NewDeviceOutOfOrder);
        };
        let context = self.reply_context();
        let wires = Wires {
            port: &self.port,
            reply,
            source,
        };
        match context
            .reply_steps(&wires, &mut held, drafter, nodes, schedule)
            .await
        {
            Ok(Step::Sent { rotation }) => {
                let Some(draft) = held.draft.take() else {
                    self.stage = Stage::Accepted(held);
                    return Err(LinkingError::NewDeviceKeys);
                };
                // The wait starts from the list the provisioning carried, and
                // no lower than the version R3 verified: a newer list that
                // does not list the device yet becomes the held list when a
                // node serves it.
                let known = self.port.device_list(&held.provisioning).clone();
                let known_bytes = self.port.device_list_bytes(&held.provisioning).to_vec();
                let mut waiting = Waiting::new(*held, draft, known, known_bytes, rotation);
                self.port.end_session(&mut waiting.provisioning);
                self.stage = Stage::Waiting(Box::new(waiting));
                Ok(ReplyOutcome::Sent)
            }
            Ok(Step::Wipe(reason)) => {
                self.stage = Stage::Accepted(held);
                self.wipe::<Dr>(reason).await;
                Ok(ReplyOutcome::Wiped(reason))
            }
            Err(error) => {
                self.stage = Stage::Accepted(held);
                Err(error)
            }
        }
    }
}

impl ReplyContext {
    async fn reply_steps<P, D, X, Dr, R, L, S>(
        &self,
        wires: &Wires<'_, X, R, L>,
        held: &mut Held<P, D>,
        drafter: &Dr,
        nodes: &NodeAddresses,
        schedule: S,
    ) -> Result<Step, LinkingError>
    where
        P: Send + Sync,
        D: NewDeviceDraft,
        R: ReplyConnector<P, Draft = D>,
        L: DeviceListSource<P>,
        Dr: ?Sized + Sync,
        X: ProvisioningPort<P, Dr, Draft = D, Grants = R::Grants>,
        S: RetryDelays,
    {
        let Wires {
            port,
            reply,
            source,
        } = wires;
        if let Some(reason) = self.cut_off(held.accepted_at) {
            return Ok(Step::Wipe(reason));
        }
        if !held.confirmed {
            return Err(LinkingError::NotConfirmed);
        }
        // R3 first: a refusal here leaves nothing made and no mailbox
        // registered at the node (ADR 0025 section 2.8.5, R10).
        let rotation = NodeRotation::new(&nodes.directory_nodes);
        let accepted_at = held.accepted_at;
        let answers = source
            .fetch_every_answer(
                &held.provisioning,
                rotation.addresses(),
                LISTING_FETCH_INTERVAL,
                &|| self.cut_off(accepted_at).is_some(),
            )
            .await?;
        let confirmation = match port.decide_reply(&held.provisioning, &answers)? {
            R3Outcome::Confirmed(confirmation) => confirmation,
            R3Outcome::AnotherHolder => return Ok(Step::Wipe(WipeReason::InitiatorNotActive)),
            R3Outcome::NotConfirmed => {
                return match self.cut_off(held.accepted_at) {
                    Some(reason) => Ok(Step::Wipe(reason)),
                    None => Err(LinkingError::DeviceListUnavailable),
                };
            }
        };
        held.floor = held.floor.max(confirmation.version());
        if self.cancel.is_cancelled() {
            return Ok(Step::Wipe(WipeReason::Cancelled));
        }
        if held.draft.is_none() {
            let draft = draft_off_the_worker(&port.seed_holder(&held.provisioning), drafter)
                .map_err(|_| LinkingError::NewDeviceKeys)?;
            held.draft = Some(draft);
        }
        let draft = held.draft.as_ref().ok_or(LinkingError::NewDeviceKeys)?;
        let grants = match register_reply_mailboxes(
            &reply.registrar(draft, &nodes.own_node),
            port.identity_doc(&held.provisioning).network_ids(),
            self,
            held.accepted_at,
            schedule,
        )
        .await?
        {
            RegisterOutcome::Registered(grants) => grants,
            RegisterOutcome::CutOff(reason) => return Ok(Step::Wipe(reason)),
        };

        let blob = if let Some(blob) = held.unsent.take() {
            blob
        } else {
            port.seal_confirmed_reply(
                &mut held.provisioning,
                &held.temporary_identity_key,
                confirmation,
                draft.device_key(),
                &grants,
            )?
        };
        // The authoritative cut-off check is inside `put_reply`, after the dial.
        match self
            .put_reply(
                *port,
                *reply,
                &held.provisioning,
                held.accepted_at,
                &blob,
                nodes,
            )
            .await
        {
            Ok(PutOutcome::Put) => {}
            Ok(PutOutcome::CutOff(reason)) => return Ok(Step::Wipe(reason)),
            Err(error) => {
                held.unsent = Some(blob);
                return Err(error);
            }
        }
        port.end_session(&mut held.provisioning);
        Ok(Step::Sent { rotation })
    }

    /// Which cut-off passed, if any: a cancel, the hard cap
    /// ([`NEW_DEVICE_WAIT`]) or the reply cut-off ([`REPLY_DEADLINE`]), checked
    /// in that order against the time since `accepted_at`.
    pub(crate) fn cut_off(&self, accepted_at: Duration) -> Option<WipeReason> {
        if self.cancel.is_cancelled() {
            return Some(WipeReason::Cancelled);
        }
        let elapsed = self.elapsed_since(accepted_at);
        if elapsed >= NEW_DEVICE_WAIT {
            return Some(WipeReason::Deadline);
        }
        reply_is_late(elapsed).then_some(WipeReason::ReplyTooLate)
    }

    /// Puts `blob` in the mailbox of the existing device that sent the
    /// provisioning, with the grant it carried for that device.
    ///
    /// The cut-off is checked after the connection is open and before the
    /// timestamp is read, so the `Put` cannot start later than
    /// [`REPLY_DEADLINE`] after `accepted_at` even when the dial takes the
    /// transport's whole operation timeout (30 s). No await lies between that
    /// check and the call that starts the `Put`. The `Put` then runs up to the
    /// same timeout, so one that starts in time may be answered up to 30 s
    /// after the cut-off; the cut-off is a rule about when it starts. A cut-off
    /// here is an outcome, not an error: the caller wipes.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NoGrantForTheInitiator`] when the provisioning carries no
    /// grant for the initiator (nothing is dialled); [`LinkingError::Transport`]
    /// when the dial or the put fails; [`LinkingError::ClockUnusable`] when the
    /// clock cannot give a time for the `Put`.
    pub async fn put_reply<P, X, Dr, R>(
        &self,
        port: &X,
        reply: &R,
        provisioning: &P,
        accepted_at: Duration,
        blob: &[u8],
        nodes: &NodeAddresses,
    ) -> Result<PutOutcome, LinkingError>
    where
        P: Send + Sync,
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
        R: ReplyConnector<P>,
    {
        // The grant the reply goes to is checked before the dial, so a
        // provisioning without one costs no connection.
        if !port.has_initiator_grant(provisioning) {
            return Err(LinkingError::NoGrantForTheInitiator);
        }
        let mut node = reply.connect_reply_node(&nodes.reply_node).await?;
        if let Some(reason) = self.cut_off(accepted_at) {
            return Ok(PutOutcome::CutOff(reason));
        }
        let timestamp_ms = now_ms(self.clock.as_ref())?;
        node.put(provisioning, blob.to_vec(), timestamp_ms).await?;
        Ok(PutOutcome::Put)
    }
}
