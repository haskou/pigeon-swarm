// SPDX-License-Identifier: AGPL-3.0-only
//! The run of the own-device revoke rotation (spec section 4.5.7, "When the
//! rotation runs"; state table rows W3, W5, W8, W9, W10, W11 and D16 of section
//! 3.2.1; ADR 0021 section 2.6).
//!
//! One run is for one network, the one whose nodes the caller passes as the
//! roles: it takes the rounds of the mailbox in that network that are due now
//! (`Profile::due_rotation_rounds`, row W3), in stored order. A round of another
//! network stays due and untouched for a run over the nodes of its own network:
//! the registration of a mailbox goes to a node of its network, and no node
//! learns a mailbox or a grantee of another network (spec section 4.5.7 draws a
//! deadline per mailbox so that the rotations of two networks are not linked).
//! Per round:
//!
//! 1. **The new write key** (row W5): the mailbox moves to version + 1 with a
//!    new write key and the round is linked to that version, in one
//!    transaction (`Profile::round_mailbox`). A round linked by an earlier run
//!    makes no second key: the stored version decides.
//! 2. **The registration** (row W5; spec section 4.5.3; ADR 0021 section 2.13):
//!    on a class U connection of its own to `roles.own()`, which carries
//!    nothing else (`RotationRegisterRetry`, over
//!    `registration::ensure_registered_with`: a version the node accepted is
//!    not sent again; a `DENIED` rotates once more). A node that cannot be
//!    reached, a refusal, `QUOTA_EXCEEDED` or `REGISTRATION_CLOSED` leave the
//!    round [`PendingStep::Registration`], and the later rounds of that
//!    mailbox wait with it. When it will be tried again is `pacing`: a
//!    `Register` that got `QUOTA_EXCEEDED` or no answer on a 60 s doubling
//!    schedule with a status ([`Messenger::rotation_status`]), every other end
//!    at the next open, never on every tick.
//! 3. **The grant-only messages** (rows W8 and W10): on a class N directory
//!    connection to `roles.named()`, never the class U one, for every account
//!    of `Profile::grantees` (the one enumeration of the accepted
//!    correspondents; `grant_seal.rs`): first the grant gate on the contact
//!    the profile holds (`Profile::held_contact_grant_refusal`), so an account
//!    no grant of this
//!    mailbox may go to (its `IdentityDoc` does not list the network) causes no
//!    request; then one learning fetch of its `DeviceList` (a list the contact
//!    rules refuse, an older one included, leaves the held verified list), then
//!    one message per active device of that list, sealed by the
//!    one send path of the profile (`Profile::seal_grant_only_for_device`: the
//!    send gate, rule R4 and the session floor of PS-260, PQXDH with ML-KEM-1024
//!    then SPQR, apply as to any message; a session-starting message travels
//!    in the 16 KiB bucket at least, or a larger one by the padding rule of
//!    spec section 3.11.1). A device that cannot be sealed for, or that a node
//!    refused, is skipped and the round goes on; so is an account whose stored
//!    contact can no longer be read, which the report counts
//!    ([`RoundReport::unreadable_contacts`]); a node that does not answer
//!    with a refusal (`TransportError::is_refusal`: no connection, a timeout,
//!    an internal failure, the own clock outside its window) leaves it
//!    [`PendingStep::GrantMessages`].
//! 4. **The queue**: the messages of the round go to the [`GrantQueue`], all or
//!    none; a refusal leaves the round [`PendingStep::GrantMessages`], which
//!    the runs of this open then pass over (`pacing`, row W8).
//! 5. **The siblings** (row W9; spec section 4.5.7, "The account's own remaining
//!    devices"): the grant of the new version goes to the active siblings
//!    (`Profile::send_sibling_grants`); its outcome does not hold the round.
//! 6. **The completion**: the round goes, its keys rotated for.
//!
//! A removed device runs nothing and sends nothing (rows W11 and D16): the run
//! refuses before any node is asked, and every send takes its own permit. No
//! log line or error of the run carries an account, a device, a grant or a
//! blob.

use std::sync::Arc;

use pigeon_crypto::write_grant::WriteGrant;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::{MailboxError, StoreError},
    own_mailboxes::OwnMailbox,
    rotation_mark::DueRound,
};

use super::Messenger;
use crate::{
    error::SdkError,
    mailbox_vault::MailboxVault as _,
    node_roles::NodeRoles,
    port::{DirectoryConnector, NodeConnector},
    registration::{PendingRotation, RegisterKind, RotationRegisterOutcome},
};

mod driver;
mod grant_queue;
mod grant_seal;
mod pacing;

pub use self::driver::ROTATION_TICK;
pub use self::grant_queue::{GrantQueue, RotationGrantDelivery, RotationGrantMessage};
pub(super) use self::pacing::RotationPacing;

/// Where a round stopped before it completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingStep {
    /// No node accepted version + 1.
    Registration,
    /// A node accepted version + 1, but the grant-only messages are not all
    /// sealed and queued.
    GrantMessages,
}

/// How one round of one mailbox ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundOutcome {
    /// A node accepted version + 1, the messages are queued and the keys of the
    /// round are rotated for.
    Completed,
    /// The round stays due: the next run takes it up where it stopped.
    Pending(PendingStep),
}

/// One round of one mailbox and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundReport {
    network: NetworkId,
    outcome: RoundOutcome,
    unreadable_contacts: usize,
}

impl RoundReport {
    /// The network of the mailbox the round is for.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// How the round ended.
    #[must_use]
    pub const fn outcome(&self) -> RoundOutcome {
        self.outcome
    }

    /// How many accepted correspondents got no grant-only message in this
    /// round because a record the profile keeps of them (the contact or the
    /// correspondent record) could not be read: each is passed over and
    /// counted, and never holds the round. 0 for a round that ended before its
    /// messages were sealed.
    #[must_use]
    pub const fn unreadable_contacts(&self) -> usize {
        self.unreadable_contacts
    }
}

/// What one run did: one entry per round that was due, none when nothing was.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotationRunReport {
    rounds: Vec<RoundReport>,
}

impl RotationRunReport {
    /// The rounds of the network of the run that were due, in stored order.
    #[must_use]
    pub fn rounds(&self) -> &[RoundReport] {
        &self.rounds
    }
}

/// The outcome of a round that waits for its registration.
const REGISTRATION_PENDING: RoundOutcome = RoundOutcome::Pending(PendingStep::Registration);

/// The outcome of a round that waits for its grant-only messages.
const MESSAGES_PENDING: RoundOutcome = RoundOutcome::Pending(PendingStep::GrantMessages);

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// Runs the rotation rounds of the mailbox in `network` that are due now,
    /// over `roles`, which must be nodes of `network` (see the module
    /// documentation). The rounds of other networks are left due.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device, before any node is
    /// asked; [`SdkError::Crypto`] for a clock before 1970; [`SdkError::Store`]
    /// when the profile cannot read or write its records;
    /// [`SdkError::OwnRecordInvalid`] for a stored schedule that does not
    /// decode or disagrees with the mailbox. What a node does is in the report,
    /// never here.
    pub async fn run_due_rotations(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        queue: &impl GrantQueue,
    ) -> Result<RotationRunReport, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        let mut rounds: Vec<RoundReport> = Vec::new();
        for round in self.profile.due_rotation_rounds()? {
            if round.network() != network {
                continue;
            }
            // The rounds of the mailbox run in stored order, each to its own
            // version: one that waits for its registration holds the later ones.
            let held = rounds
                .iter()
                .any(|earlier| earlier.outcome == REGISTRATION_PENDING);
            let report = if held {
                RoundReport::before_the_messages(network, REGISTRATION_PENDING)
            } else if let Some(step) = self.rotation.parked(&round) {
                // Pending until the next open (row W8): no request, not on
                // every tick (module `pacing`).
                RoundReport::before_the_messages(network, RoundOutcome::Pending(step))
            } else {
                self.run_round(roles, queue, &round).await?
            };
            rounds.push(report);
        }
        Ok(RotationRunReport { rounds })
    }

    /// The rotations of this device that wait for a node to accept their new
    /// write key after a `QUOTA_EXCEEDED` or no answer, ascending by network:
    /// what a UI shows ("your devices are being updated, retrying"). Each one
    /// is sent again on the schedule of 60 s, doubling to 16 min, and leaves the
    /// list when a node accepts it. It names no key and no mailbox.
    #[must_use]
    pub fn rotation_status(&self) -> Vec<PendingRotation> {
        self.rotation.retry().status()
    }

    /// Steps 1 to 6 of the module documentation for one round.
    async fn run_round(
        &self,
        roles: &NodeRoles,
        queue: &impl GrantQueue,
        round: &DueRound,
    ) -> Result<RoundReport, SdkError> {
        let network = round.network();
        let Some(mailbox) = self.profile.round_mailbox(round, self.clock.as_ref())? else {
            return Ok(RoundReport::before_the_messages(
                network,
                REGISTRATION_PENDING,
            ));
        };
        let Some(mailbox) = self.register(roles.own(), mailbox, round).await? else {
            return Ok(RoundReport::before_the_messages(
                network,
                REGISTRATION_PENDING,
            ));
        };
        let Some(sealed) = self.seal_grants(roles.named(), network).await? else {
            return Ok(self.awaiting_the_messages(round, 0));
        };
        let report = |outcome| RoundReport {
            network: network.clone(),
            outcome,
            unreadable_contacts: sealed.unreadable_contacts,
        };
        match queue.queue(&sealed.messages).await {
            Ok(()) => {}
            Err(SdkError::OwnDeviceRemoved) => return Err(SdkError::OwnDeviceRemoved),
            Err(_) => return Ok(self.awaiting_the_messages(round, sealed.unreadable_contacts)),
        }
        let grant = WriteGrant::new(
            mailbox.network().clone(),
            mailbox.mailbox_id(),
            mailbox.write_key(),
            mailbox.registration_version(),
        );
        // Row W9: the siblings get what reaches them in this run, and the round
        // completes after this step whatever it reached, so a sibling missed
        // here gets nothing more from this round. Only the fallback of spec
        // section 4.5.7 would recover it, and that fallback is not built: it
        // comes with own-device sync (row G14). Only a removal the step learned
        // stops the run (rows W11 and D16).
        let siblings = self
            .profile
            .send_sibling_grants(
                &self.account,
                &self.connector,
                &[roles.named()],
                &grant,
                Arc::clone(&self.clock),
            )
            .await;
        if matches!(siblings, Err(SdkError::OwnDeviceRemoved)) {
            return Err(SdkError::OwnDeviceRemoved);
        }
        self.profile.complete_rotation_round(round)?;
        Ok(report(RoundOutcome::Completed))
    }

    /// Step 2: the registration of the newest version of `mailbox` on a class U
    /// connection of its own to `address`, a `Replace` at a node that holds the
    /// mailbox (rows W5 to W7). The mailbox as the node holds it, or `None`
    /// when no node accepted it in this run. A `Register` that got
    /// `QUOTA_EXCEEDED` or no answer, and the wait that follows it, leave the
    /// round on the schedule of the retry: no connection is opened while it
    /// waits. Any other end parks the round until the next open.
    async fn register(
        &self,
        address: &str,
        mailbox: OwnMailbox,
        round: &DueRound,
    ) -> Result<Option<OwnMailbox>, SdkError> {
        let network = mailbox.network();
        let retry = self.rotation.retry();
        if retry.is_waiting(network, self.clock.as_ref()) {
            return Ok(None);
        }
        let Ok(mut node) = self.connector.connect_own(address).await else {
            self.rotation.park(round, PendingStep::Registration);
            return Ok(None);
        };
        let registered = retry
            .register(
                &mut node,
                address,
                self.profile,
                self.clock.as_ref(),
                network,
                RegisterKind::Replace,
            )
            .await;
        match registered {
            Ok(RotationRegisterOutcome::Registered(mailbox)) => Ok(Some(mailbox)),
            Ok(RotationRegisterOutcome::Retrying | RotationRegisterOutcome::Waiting) => Ok(None),
            Err(
                SdkError::Transport(_)
                | SdkError::RegistrationRefused
                | SdkError::Store(StoreError::Mailbox(MailboxError::OwnMailboxChanged)),
            ) => {
                self.rotation.park(round, PendingStep::Registration);
                Ok(None)
            }
            Err(other) => Err(other),
        }
    }

    /// The report of a round whose grant-only messages are not all sealed and
    /// queued: the round is passed over until the next open (row W8).
    fn awaiting_the_messages(&self, round: &DueRound, unreadable_contacts: usize) -> RoundReport {
        self.rotation.park(round, PendingStep::GrantMessages);
        RoundReport {
            network: round.network().clone(),
            outcome: MESSAGES_PENDING,
            unreadable_contacts,
        }
    }
}

impl RoundReport {
    /// The report of a round of the mailbox in `network` that ended with
    /// `outcome` before its messages were sealed.
    fn before_the_messages(network: &NetworkId, outcome: RoundOutcome) -> Self {
        Self {
            network: network.clone(),
            outcome,
            unreadable_contacts: 0,
        }
    }
}

#[cfg(test)]
#[expect(
    refining_impl_trait_internal,
    reason = "the queue double of the tests returns a `Send` future, which a product queue cannot: it delivers through the profile, which is not `Sync`"
)]
mod tests;
