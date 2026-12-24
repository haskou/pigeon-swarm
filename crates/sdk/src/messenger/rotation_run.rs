// SPDX-License-Identifier: AGPL-3.0-only
//! The run of the own-device revoke rotation (spec section 4.5.7; rows W3 to W11 and D16 of section
//! 3.2.1; ADR 0021 section 2.6).
//!
//! One run is for one network, the one whose nodes the caller passes. It takes the rounds of that
//! network that are due (`Profile::due_rotation_rounds`, row W3) in stored order; a round of
//! another network stays untouched, so no node learns a mailbox or a grantee of another network.
//! Per round:
//! 1. the new write key (W5): version + 1 and the link of the round, in one transaction;
//! 2. the registration (W5) on a class U connection of its own to `roles.own()`;
//! 3. the grant-only messages (W8, W10) on a class N connection to `roles.named()`, never the class
//!    U one, into the intro queue of each device and never by `Put` (ADR 0021 section 2.16);
//! 4. the queue ([`GrantQueue`]); 5. the siblings (W9); 6. the completion, once no message is left.
//!
//! A round that stops before that waits in `RotationPacing` and is tried again while the messenger
//! lives. After the rounds comes the fan-out of the messages about a change outside a round
//! ([`Messenger::fan_out_grants`]), once its own wait is over. A removed device runs nothing (W11,
//! D16): the run refuses before any node is asked, and every send takes its own permit. No log line
//! or error carries an account, a device, a grant or a blob. Further reasoning: ADR 0021 section
//! 2.15.

use std::sync::Arc;

use pigeon_core::rotation::rounds::DueRound;
use pigeon_store::own_mailboxes::OwnMailbox;

use super::{Messenger, pacing::RoundKey};
use crate::{
    error::SdkError,
    grant_node::node_of_address,
    identifiers::NetworkId,
    mailbox_vault::{MailboxVault as _, OwnMailboxGrant as _, is_registered_at, mailbox_node},
    node_roles::NodeRoles,
    port::{DirectoryConnector, NodeConnector},
    registration::{PendingRotation, RegisterKind, RotationRegisterOutcome, RotationRetryCause},
};

mod driver;
mod grant_queue;
mod grant_seal;

pub use self::driver::ROTATION_TICK;
pub use self::grant_queue::{GrantQueue, RotationGrantDelivery, RotationGrantMessage};

/// Where a round stopped before it completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "where a round stopped: a caller handles each step, a step added later must break the match"
)]
pub enum PendingStep {
    /// No node accepted version + 1.
    Registration,
    /// A node accepted version + 1, but the grant-only messages have not all
    /// had their turn.
    GrantMessages,
}

/// How one round of one mailbox ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "how a round ended: completed or still due, which a caller must each handle"
)]
pub enum RoundOutcome {
    /// A node accepted version + 1, every message was taken or refused by a node
    /// and the keys of the round are rotated for.
    Completed,
    /// The round stays due: a run takes it up where it stopped, once its wait is
    /// over ([`Messenger::rotation_status`]).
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
    /// messages were collected, and only those met so far for a round whose
    /// collection stopped at a node that did not answer.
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
    /// documentation). The rounds of other networks are left due. A round that
    /// failed is passed over with no request until its wait is over: 60 s, then
    /// twice the wait each time, up to 16 min. The messages of
    /// [`Messenger::fan_out_grants`] that are left go on here on the same waits.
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
        let mut run = self.run_rounds_of(network, roles, queue).await;
        // The rounds tell of their own rotations; this tells of every other change, and what it
        // leaves is no failure of the rounds. Boxed, as at the open of the inbox.
        if !matches!(run, Err(SdkError::OwnDeviceRemoved))
            && !self
                .rotation
                .fan_out_waits(network.as_proto(), self.clock.as_ref())
            && matches!(
                Box::pin(self.fan_out_grants(network, roles)).await,
                Err(SdkError::OwnDeviceRemoved)
            )
        {
            run = Err(SdkError::OwnDeviceRemoved);
        }
        if matches!(run, Err(SdkError::OwnDeviceRemoved)) {
            self.rotation.end_every_wait();
        }
        run
    }

    /// [`Messenger::run_due_rotations`] before a removal ends the waits.
    async fn run_rounds_of(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        queue: &impl GrantQueue,
    ) -> Result<RotationRunReport, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        let due: Vec<(RoundKey, DueRound)> = self
            .profile
            .due_rotation_rounds()?
            .into_iter()
            .filter(|round| round.network() == network.as_proto())
            .map(|round| (RoundKey::of(&round), round))
            .collect();
        let keys: Vec<RoundKey> = due.iter().map(|(key, _)| key.clone()).collect();
        self.rotation.keep_due(network.as_proto(), &keys);
        let mut rounds: Vec<RoundReport> = Vec::new();
        for (key, round) in due {
            // The rounds of the mailbox run in stored order, each to its own
            // version: one that waits for its registration holds the later ones.
            let held = rounds
                .iter()
                .any(|earlier| earlier.outcome == REGISTRATION_PENDING);
            let report = if held {
                RoundReport::before_the_messages(network, REGISTRATION_PENDING)
            } else if self.rotation.messages_wait(&key, self.clock.as_ref()) {
                RoundReport::before_the_messages(network, MESSAGES_PENDING)
            } else {
                self.run_round(roles, queue, key, round).await?
            };
            rounds.push(report);
        }
        Ok(RotationRunReport { rounds })
    }

    /// The rotations of this device that wait for their next attempt, ascending
    /// by network: what a UI shows. One entry for each mailbox whose new write
    /// key no node accepted yet, then one for each round whose messages are not
    /// all delivered. Each is tried again after 60 s, the wait doubling to
    /// 16 min, and leaves the list when it no longer waits. It names no key, no
    /// mailbox and no contact.
    #[must_use]
    pub fn rotation_status(&self) -> Vec<PendingRotation> {
        self.rotation.status()
    }

    /// Steps 1 to 6 of the module documentation for one round.
    async fn run_round(
        &self,
        roles: &NodeRoles,
        queue: &impl GrantQueue,
        key: RoundKey,
        round: DueRound,
    ) -> Result<RoundReport, SdkError> {
        let network = NetworkId::from_proto(round.network().clone());
        // The grants of the round name the node the new key is registered at: a
        // node address that cannot be named stops the round before it moves anything.
        node_of_address(roles.own())?;
        let Some(mailbox) = self.profile.round_mailbox(&round, self.clock.as_ref())? else {
            return Ok(RoundReport::before_the_messages(
                &network,
                REGISTRATION_PENDING,
            ));
        };
        let Some(mailbox) = self.register(roles.own(), mailbox).await? else {
            return Ok(RoundReport::before_the_messages(
                &network,
                REGISTRATION_PENDING,
            ));
        };
        // This run reads the mailbox at the node that now holds the new version, and the grant
        // checks of the round below name it (ADR 0021 section 2.16.1, item 2).
        self.profile
            .note_reading_node(network.as_proto(), roles.own());
        match self
            .finish_registered_round(roles, queue, round, &mailbox)
            .await
        {
            Ok(finish) => {
                let outcome = match finish.waits {
                    None => {
                        self.rotation.completed(&key);
                        RoundOutcome::Completed
                    }
                    Some(cause) => {
                        self.rotation
                            .messages_failed(key, cause, self.clock.as_ref());
                        MESSAGES_PENDING
                    }
                };
                Ok(RoundReport {
                    network,
                    outcome,
                    unreadable_contacts: finish.unreadable_contacts,
                })
            }
            Err(SdkError::OwnDeviceRemoved) => Err(SdkError::OwnDeviceRemoved),
            Err(error) => {
                self.rotation.messages_failed(
                    key,
                    RotationRetryCause::LocalFailure,
                    self.clock.as_ref(),
                );
                Err(error)
            }
        }
    }

    /// Steps 3 to 6 for `round`, whose `mailbox` the node of `roles.own()` holds
    /// at its newest version. What was collected before a node stopped answering
    /// is handed on first, so a long list of contacts makes progress at every
    /// attempt.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] when a step learned the removal; any other
    /// error is a failure of this device.
    async fn finish_registered_round(
        &self,
        roles: &NodeRoles,
        queue: &impl GrantQueue,
        round: DueRound,
        mailbox: &OwnMailbox,
    ) -> Result<RoundFinish, SdkError> {
        let collected = self.collect_grants(roles.named(), mailbox).await?;
        let waits = |cause| RoundFinish {
            waits: Some(cause),
            unreadable_contacts: collected.unreadable_contacts,
        };
        if collected.complete || !collected.messages.is_empty() {
            match queue.queue(&collected.messages).await {
                Ok(()) => {}
                Err(SdkError::OwnDeviceRemoved) => return Err(SdkError::OwnDeviceRemoved),
                Err(SdkError::Transport(_)) => return Ok(waits(RotationRetryCause::GrantMessages)),
                Err(_) => return Ok(waits(RotationRetryCause::LocalFailure)),
            }
        }
        if !collected.complete {
            return Ok(waits(RotationRetryCause::GrantMessages));
        }
        let node =
            mailbox_node(self.profile, mailbox, roles.own())?.ok_or(SdkError::GrantNodeInvalid)?;
        let grant = mailbox.write_grant(node);
        // Row W9: the siblings get what reaches them in this run, and the round
        // completes after this step whatever it reached, so a sibling missed
        // here gets nothing more from this round. Only the fallback of ADR 0021
        // section 2.6.1 would recover it, and that fallback is not built: it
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
        Ok(RoundFinish {
            waits: None,
            unreadable_contacts: collected.unreadable_contacts,
        })
    }

    /// Step 2: the registration of the newest version of `mailbox` on a class U
    /// connection of its own to `address`, a `Replace` at a node that holds the
    /// mailbox (rows W5 to W7). The mailbox as the node holds it, or `None` when
    /// it waits for its next attempt. No connection is opened while it waits, nor
    /// for a version the node already accepted at `address`: the retry of the
    /// messages shows the node of the mailbox nothing, and a node that is down
    /// holds none. Another address of that node is dialled first: no grant names
    /// an address that proved nothing yet.
    ///
    /// # Errors
    /// A failure of this device, after which the mailbox waits as after any other;
    /// [`SdkError::OwnDeviceRemoved`].
    async fn register(
        &self,
        address: &str,
        mailbox: OwnMailbox,
    ) -> Result<Option<OwnMailbox>, SdkError> {
        let retry = self.rotation.retry();
        let clock = self.clock.as_ref();
        let accepted = is_registered_at(self.profile, &mailbox, address);
        if matches!(accepted, Ok(true)) {
            retry.end_wait(mailbox.network());
            return Ok(Some(mailbox));
        }
        let network = mailbox.network();
        if retry.is_waiting(network, clock) {
            return Ok(None);
        }
        if let Err(error) = accepted {
            retry.failed_with_no_send(network, RotationRetryCause::LocalFailure, clock);
            return Err(error);
        }
        let Ok(mut node) = self.connector.connect_own(address).await else {
            retry.failed_with_no_send(network, RotationRetryCause::NoAnswer, clock);
            return Ok(None);
        };
        let registered = retry
            .register(
                &mut node,
                address,
                self.profile,
                clock,
                network,
                RegisterKind::Replace,
            )
            .await?;
        Ok(match registered {
            RotationRegisterOutcome::Registered(mailbox) => Some(mailbox),
            RotationRegisterOutcome::Retrying | RotationRegisterOutcome::Waiting => None,
        })
    }
}

/// How the steps after the registration of a round ended.
struct RoundFinish {
    /// Why the round waits; `None` when it completed.
    waits: Option<RotationRetryCause>,
    unreadable_contacts: usize,
}

impl RoundReport {
    /// The report of a round of the mailbox in `network` that ended with
    /// `outcome` before its messages were collected.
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
