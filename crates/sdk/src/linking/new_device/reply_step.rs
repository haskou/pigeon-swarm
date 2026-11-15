// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of the new device (ADR 0025 section 2.8.4, "The reply", after the
//! checks R3 of ADR 0011 section 2.6 and the order N7 of section 2.8.3).
//!
//! [`NewDeviceLinking::send_reply`] is the one place where the new device
//! leaves the memory-only phase toward the network with something of its own,
//! so its order is the rule:
//!
//! 0. a cancel by the user wipes everything before anything else, and again
//!    before the put;
//! 1. the hard cap and the reply cut-off are checked first: a reply that would
//!    go later than [`REPLY_DEADLINE`] after the acceptance is not sent, and
//!    the linking is wiped;
//! 2. without the local confirmation of the safety number nothing happens: no
//!    key, no request ([`LinkingError::NotConfirmed`]); the invitation was
//!    already withdrawn at the acceptance (N7, in `poll`);
//! 3. R3: the `DeviceList` is fetched, from a node and verified, and the
//!    sending device must still be its active holder, or the linking is wiped.
//!    It comes before anything is made or registered, so a refusal leaves no
//!    mailbox at the node (R10);
//! 4. the keys of the device are made from the seed ([`DeviceDrafter`]) and its
//!    mailboxes are registered at its own node;
//! 5. the reply is sealed on the temporary session, which then ends, and put in
//!    the mailbox of the existing device with the grant the provisioning
//!    carried for it. The cut-off and the cancel are checked a last time inside
//!    [`ReplyContext::put_reply`], after the connection to the node is open and
//!    right before the `Put` (a dial may take up to the transport's operation
//!    timeout, 30 s, `transport.rs`), and the timestamp of the `Put` is read
//!    there.

use std::time::Duration;

use pigeon_core::envelope::{Envelope, TEMPORARY_SENDER_CLAIM};
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    identity_records::{
        identity_doc::VerifiedIdentityDoc, linking_bundle::verified::LINKING_DEVICE_ID,
    },
    write_grant::WriteGrant,
};
use pigeon_proto::mailbox::MailboxId;

use super::{
    DeviceDraft, DeviceDrafter, FreshDeviceList, Held, NEW_DEVICE_WAIT, NewDeviceLinking,
    NodeAddresses, ProvisionedSeed, REPLY_DEADLINE, ReplyContext, Stage, WipeReason,
    draft::draft_off_the_worker, listing::fetch_verified, rotation::NodeRotation, wait::Waiting,
};
use crate::{
    error::SdkError,
    linking::{
        LinkingError,
        payload::GrantSender,
        publish::now_ms,
        receive::{AcceptedProvisioning, PreActivationPermit},
    },
    mailbox_vault::MailboxVault,
    peer::HeldDeviceList,
    port::{DirectoryConnector, LinkingConnector, NodeConnector, OutboundNode},
    registration::ensure_registered,
};

/// What `send_reply` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyOutcome {
    /// The reply is in the existing device's mailbox; the device waits for its
    /// listing ([`NewDeviceLinking::wait`]).
    Sent,
    /// The reply was not sent and everything was wiped, for this reason.
    Wiped(WipeReason),
}

/// What [`ReplyContext::put_reply`] did.
pub(super) enum PutOutcome {
    /// The `Put` was accepted by the node.
    Put,
    /// The cancel, the hard cap or the reply cut-off came first (checked after
    /// the dial); nothing was put.
    CutOff(WipeReason),
}

/// What the steps of the reply decided.
enum Step {
    Sent {
        list: FreshDeviceList,
        list_bytes: Vec<u8>,
        rotation: NodeRotation,
    },
    Wipe(WipeReason),
}

/// Whether a reply sent after `elapsed` since the acceptance is too late: more
/// than [`REPLY_DEADLINE`]. Exactly the deadline is still in time.
pub(super) const fn reply_is_late(elapsed: std::time::Duration) -> bool {
    elapsed.as_nanos() > REPLY_DEADLINE.as_nanos()
}

impl<C: LinkingConnector> NewDeviceLinking<C> {
    /// Sends the one reply. See the module documentation for the order.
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
    pub async fn send_reply<K>(
        &mut self,
        connector: &K,
        drafter: &dyn DeviceDrafter,
        nodes: &NodeAddresses,
    ) -> Result<ReplyOutcome, LinkingError>
    where
        K: NodeConnector + DirectoryConnector,
    {
        let stage = std::mem::replace(&mut self.stage, Stage::Over);
        let Stage::Accepted(mut held) = stage else {
            self.stage = stage;
            return Err(LinkingError::NewDeviceOutOfOrder);
        };
        let context = self.reply_context();
        match context
            .reply_steps(&mut held, connector, drafter, nodes)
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
                let waiting = Waiting::new(*held, draft, list.into_list(), list_bytes, rotation);
                self.stage = Stage::Waiting(Box::new(waiting));
                Ok(ReplyOutcome::Sent)
            }
            Ok(Step::Wipe(reason)) => {
                self.stage = Stage::Accepted(held);
                self.wipe(reason).await;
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
    async fn reply_steps<K>(
        &self,
        held: &mut Held,
        connector: &K,
        drafter: &dyn DeviceDrafter,
        nodes: &NodeAddresses,
    ) -> Result<Step, LinkingError>
    where
        K: NodeConnector + DirectoryConnector,
    {
        if let Some(reason) = self.cut_off(held.accepted_at) {
            return Ok(Step::Wipe(reason));
        }
        if !held.confirmed {
            return Err(LinkingError::NotConfirmed);
        }
        // R3 first: a refusal here leaves nothing made and no mailbox
        // registered at the node (ADR 0025 section 2.8.5, R10).
        let mut rotation = NodeRotation::new(&nodes.directory_nodes);
        let (list, list_bytes) = fetch_verified(
            connector,
            &mut rotation,
            &held.provisioning,
            HeldDeviceList::new(
                held.provisioning.device_list(),
                held.provisioning.device_list_bytes(),
            ),
        )
        .await?;
        let initiator = *held.provisioning.initiator();
        if list.list().active_device(initiator.device_id()) != Some(initiator) {
            return Ok(Step::Wipe(WipeReason::InitiatorNotActive));
        }
        if self.cancel.is_cancelled() {
            return Ok(Step::Wipe(WipeReason::Cancelled));
        }
        if held.draft.is_none() {
            let draft =
                draft_off_the_worker(drafter, &ProvisionedSeed::new(held.provisioning.seed()))
                    .map_err(|_| LinkingError::NewDeviceKeys)?;
            held.draft = Some(draft);
        }
        let draft = held.draft.as_deref().ok_or(LinkingError::NewDeviceKeys)?;
        let grants = register_mailboxes(
            connector,
            draft,
            held.provisioning.identity_doc(),
            &nodes.own_node,
            self.clock.as_ref(),
        )
        .await?;

        let blob = if let Some(blob) = held.unsent.take() {
            blob
        } else {
            let ciphertext =
                held.provisioning
                    .seal_confirmed_reply(&list, draft.device_key(), &grants)?;
            reply_envelope(held, ciphertext)?
        };
        // The authoritative cut-off check is inside `put_reply`, after the dial.
        match self
            .put_reply(
                connector,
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
        held.provisioning.end_session();
        Ok(Step::Sent {
            list,
            list_bytes,
            rotation,
        })
    }

    /// Which cut-off passed, if any: a cancel, the hard cap
    /// ([`NEW_DEVICE_WAIT`]) or the reply cut-off ([`REPLY_DEADLINE`]), checked
    /// in that order against the time since `accepted_at`.
    pub(super) fn cut_off(&self, accepted_at: Duration) -> Option<WipeReason> {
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
    /// transport's whole operation timeout (30 s, `transport.rs`). No await lies
    /// between that check and the call that starts the `Put`. The `Put` then
    /// runs up to the same timeout, so one that starts in time may be answered
    /// up to 30 s after the cut-off; the cut-off is a rule about when it
    /// starts. A cut-off here is an outcome, not an error: the caller wipes.
    pub(super) async fn put_reply<K: NodeConnector>(
        &self,
        connector: &K,
        provisioning: &AcceptedProvisioning,
        accepted_at: Duration,
        blob: &[u8],
        nodes: &NodeAddresses,
    ) -> Result<PutOutcome, LinkingError> {
        let sender =
            GrantSender::of_device(provisioning.account_id(), provisioning.initiator().key());
        let carried = provisioning
            .grants()
            .iter()
            .find(|carried| carried.sender() == &sender)
            .ok_or(LinkingError::NoGrantForTheInitiator)?;
        let mut node = connector.connect_outbound(&nodes.reply_node).await?;
        if let Some(reason) = self.cut_off(accepted_at) {
            return Ok(PutOutcome::CutOff(reason));
        }
        let timestamp_ms = now_ms(self.clock.as_ref())?;
        let mailbox: &MailboxId = carried.grant().mailbox_id();
        // No profile and no observed set exist before the activation: the
        // reply is the one put of the pre-activation permit (ADR 0025 section
        // 2.8.4; holder SL-HOLD-PS1114, B6).
        let permit = PreActivationPermit::for_reply(provisioning);
        node.put(
            mailbox,
            blob.to_vec(),
            carried.grant().write_key(),
            timestamp_ms,
            permit.into(),
        )
        .await?;
        Ok(PutOutcome::Put)
    }
}

/// The blob of the reply: the clear header names the temporary identity key,
/// the all-zero claim of a sender with no PQ key, and device 1 (ADR 0025
/// section 2.8.4, A1).
pub(super) fn reply_envelope(held: &Held, ciphertext: Vec<u8>) -> Result<Vec<u8>, LinkingError> {
    // Device 1 is always a valid id; the error arm is unreachable but typed.
    let sender_device =
        DeviceId::new(LINKING_DEVICE_ID).map_err(|_| LinkingError::NewDeviceOutOfOrder)?;
    Ok(Envelope {
        sender_identity: held.temporary_identity_key,
        sender_claim: TEMPORARY_SENDER_CLAIM,
        sender_device,
        ciphertext,
    }
    .encode())
}

/// Creates (or loads) the mailbox of every network of the account in the
/// draft's vault, registers each at `own_node`, and returns one write grant per
/// network, ascending by network id (the order of the `IdentityDoc`).
async fn register_mailboxes<K: NodeConnector>(
    connector: &K,
    draft: &dyn DeviceDraft,
    identity_doc: &VerifiedIdentityDoc,
    own_node: &str,
    clock: &dyn Clock,
) -> Result<Vec<WriteGrant>, LinkingError> {
    let mut node = connector.connect_own(own_node).await?;
    let vault = draft.mailboxes();
    let mut grants = Vec::with_capacity(identity_doc.network_ids().len());
    for network in identity_doc.network_ids() {
        let existing = vault
            .load(network)
            .map_err(|_| LinkingError::NewDeviceKeys)?;
        let mailbox = match existing {
            Some(mailbox) => mailbox,
            None => vault
                .create(network, clock)
                .map_err(|_| LinkingError::NewDeviceKeys)?,
        };
        let registered = ensure_registered(&mut node, own_node, vault, clock, mailbox)
            .await
            .map_err(registration_error)?;
        grants.push(WriteGrant::new(
            network.clone(),
            registered.mailbox_id(),
            registered.write_key(),
            registered.registration_version(),
        ));
    }
    Ok(grants)
}

fn registration_error(error: SdkError) -> LinkingError {
    match error {
        SdkError::Transport(transport) => LinkingError::Transport(transport),
        SdkError::RegistrationRefused => LinkingError::MailboxRegistrationRefused,
        _ => LinkingError::NewDeviceKeys,
    }
}
