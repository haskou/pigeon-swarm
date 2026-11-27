// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of the new device (ADR 0025 section 2.8.4, "The reply", after the
//! checks R3 of ADR 0011 section 2.6 and the order N7 of section 2.8.3).
//!
//! [`Machine::send_reply`] is the one place where the new device leaves the
//! memory-only phase toward the network with something of its own, so its
//! order is the rule:
//!
//! 0. a cancel by the user wipes everything before anything else, and again
//!    before the put;
//! 1. the hard cap and the reply cut-off are checked first: a reply that would
//!    go later than [`REPLY_DEADLINE`] after the acceptance is not sent, and
//!    the linking is wiped;
//! 2. without the local confirmation of the account number nothing happens: no
//!    key, no request ([`LinkingError::NotConfirmed`]); the invitation was
//!    already withdrawn at the acceptance (N7, in `poll`);
//! 3. R3: the `DeviceList` is fetched, from a node and verified, and the
//!    sending device must still be its active holder, or the linking is wiped.
//!    It comes before anything is made or registered, so a refusal leaves no
//!    mailbox at the node (R10);
//! 4. the keys of the device are made from the seed (through the
//!    [`SeedDraft`] port) and its mailboxes are registered at its own node; a
//!    `Register` that gets no answer is sent again, unchanged, until the reply
//!    deadline (`register_retry`);
//! 5. the reply is sealed on the temporary session, which then ends, and put in
//!    the mailbox of the existing device with the grant the provisioning
//!    carried for it. The cut-off and the cancel are checked a last time inside
//!    [`ReplyContext::put_reply`], after the connection to the node is open and
//!    right before the `Put` (a dial may take up to the transport's operation
//!    timeout, 30 s), and the timestamp of the `Put` is read there.

pub(super) mod register_retry;

use std::time::Duration;

use self::register_retry::{RegisterOutcome, register_reply_mailboxes};
use super::{Held, Machine, ReplyContext, Stage, WipeReason, wait::Waiting};
use crate::{
    draft::{NewDeviceDraft, NodeAddresses, draft_off_the_worker},
    error::LinkingError,
    invitation::InvitationPort,
    provisioning::{AcceptRounds, ProvisioningPort},
    reply::{DeviceListSource, ReplyConnector, ReplyNode, RetryDelays},
    rotation::NodeRotation,
    timers::{NEW_DEVICE_WAIT, REPLY_DEADLINE},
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

/// What the steps of the reply decided. `F` is the token of the fresh
/// `DeviceList` of R3.
enum Step<F> {
    Sent {
        list: F,
        list_bytes: Vec<u8>,
        rotation: NodeRotation,
    },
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
            Ok(Step::Sent {
                list,
                list_bytes,
                rotation,
            }) => {
                let Some(draft) = held.draft.take() else {
                    self.stage = Stage::Accepted(held);
                    return Err(LinkingError::NewDeviceKeys);
                };
                let mut waiting = Waiting::new(
                    *held,
                    draft,
                    self.port.take_fresh_list(list),
                    list_bytes,
                    rotation,
                );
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
    ) -> Result<Step<X::Fresh>, LinkingError>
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
        let mut rotation = NodeRotation::new(&nodes.directory_nodes);
        let (list, list_bytes) =
            super::fetch_verified(*source, *port, &mut rotation, &held.provisioning).await?;
        let initiator = *port.initiator(&held.provisioning);
        if port.fresh_list(&list).active_device(initiator.device_id()) != Some(initiator) {
            return Ok(Step::Wipe(WipeReason::InitiatorNotActive));
        }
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
                &list,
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
        Ok(Step::Sent {
            list,
            list_bytes,
            rotation,
        })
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
