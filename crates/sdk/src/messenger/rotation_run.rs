// SPDX-License-Identifier: AGPL-3.0-only
//! The run of the own-device revoke rotation (spec section 4.5.7; rows W3 to W11 and D16 of section
//! 3.2.1; ADR 0021 section 2.6).
//!
//! One run is for one network, the one whose nodes the caller passes. It takes the rounds of that
//! network that are due (`Profile::due_rotation_rounds`, row W3) in stored order; a round of
//! another network stays untouched, so no node learns a mailbox of another network. Per round:
//! 1. the new write key (W5): version + 1, the link of the round and who is still to be told, in
//!    one transaction;
//! 2. the registration (W5) on a class U connection of its own to `roles.own()`;
//! 3. the completion (W8): the old write key is dead at that node, whoever has been told.
//!
//! A round that no node accepted waits in `RotationPacing` and is tried again while the messenger
//! lives. After the rounds comes the fan-out, which tells the contacts and the other devices of
//! every change ([`Messenger::fan_out_grants`]), once its own wait is over. A removed device runs
//! nothing (W11, D16): the run refuses before any node is asked, and every send takes its own
//! permit. No log line or error carries an account, a device, a grant or a blob. Further reasoning:
//! ADR 0021 section 2.15.

use pigeon_core::rotation::rounds::DueRound;
use pigeon_store::own_mailboxes::OwnMailbox;

use super::Messenger;
use crate::{
    error::SdkError,
    grant_node::node_of_address,
    identifiers::NetworkId,
    mailbox_vault::{MailboxVault as _, is_registered_at},
    node_roles::NodeRoles,
    port::{DirectoryConnector, NodeConnector},
    profile::UseOfNetwork,
    registration::{PendingRotation, RegisterKind, RotationRegisterOutcome, RotationRetryCause},
};

mod driver;

pub use self::driver::ROTATION_TICK;

/// Where a round stopped before it completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "where a round stopped: a caller handles each step, a step added later must break the match"
)]
pub enum PendingStep {
    /// No node accepted version + 1.
    Registration,
}

/// How one round of one mailbox ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "how a round ended: completed or still due, which a caller must each handle"
)]
pub enum RoundOutcome {
    /// A node accepted version + 1 and the keys of the round are rotated for. The
    /// contacts and the other devices are told afterwards
    /// ([`Messenger::fan_out_grants`]).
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

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// Runs the rotation rounds of the mailbox in `network` that are due now,
    /// over `roles`, which must be nodes of `network` (see the module
    /// documentation), then tells the contacts and the other devices that still
    /// have to be told of the grant ([`Messenger::fan_out_grants`]). The rounds
    /// of other networks are left due. A round that failed is passed over with no
    /// request until its wait is over: 60 s, then twice the wait each time, up to
    /// 16 min. The messages have a wait of their own on the same schedule.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device, before any node is
    /// asked; [`SdkError::NetworkNotInUse`] when the use of `network` on this device ended
    /// during the run; [`SdkError::Crypto`] for a clock before 1970; [`SdkError::Store`]
    /// when the profile cannot read or write its records;
    /// [`SdkError::OwnRecordInvalid`] for a stored schedule that does not
    /// decode or disagrees with the mailbox. What a node does is in the report,
    /// never here.
    pub async fn run_due_rotations(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> Result<RotationRunReport, SdkError> {
        let mut run = self.run_rounds_of(network, roles).await;
        // What the messages leave is no failure of the rounds. Boxed, as at the open of the inbox.
        if !run.as_ref().is_err_and(SdkError::ends_the_work)
            && let Err(ended) = Box::pin(self.fan_out_when_due(network, roles)).await
            && ended.ends_the_work()
        {
            run = Err(ended);
        }
        if matches!(run, Err(SdkError::OwnDeviceRemoved)) {
            self.rotation.end_every_wait();
        }
        if matches!(run, Err(SdkError::NetworkNotInUse)) {
            self.rotation.forget_network(network.as_proto());
        }
        run
    }

    /// [`Messenger::run_due_rotations`] before a removal ends the waits.
    async fn run_rounds_of(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> Result<RotationRunReport, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        let mut due = self.profile.due_rotation_rounds()?;
        due.retain(|round| round.network() == network.as_proto());
        if due.is_empty() {
            // Another handle of the profile completed what waited here.
            self.rotation.retry().end_wait(network.as_proto());
            return Ok(RotationRunReport::default());
        }
        let used = self.profile.use_of(network)?;
        let mut rounds: Vec<RoundReport> = Vec::new();
        for round in due {
            // The rounds of the mailbox run in stored order, each to its own
            // version: one that waits for its registration holds the later ones.
            let held = rounds
                .iter()
                .any(|earlier| earlier.outcome == REGISTRATION_PENDING);
            let outcome = if held {
                REGISTRATION_PENDING
            } else {
                self.run_round(roles, round, &used).await?
            };
            rounds.push(RoundReport {
                network: network.clone(),
                outcome,
            });
        }
        Ok(RotationRunReport { rounds })
    }

    /// The rotations of this device that wait for their next attempt, ascending
    /// by network: what a UI shows. One entry for each mailbox whose new write
    /// key no node accepted yet, then one for each network in which a contact or
    /// another device that is still to be told of the grant had no turn yet: from
    /// the first run that left somebody without one until everybody had one. Each
    /// is tried again after 60 s, the wait doubling to 16 min. It names no key, no
    /// mailbox and no contact.
    #[must_use]
    pub fn rotation_status(&self) -> Vec<PendingRotation> {
        self.rotation.status()
    }

    /// Steps 1 to 3 of the module documentation for one round.
    async fn run_round(
        &self,
        roles: &NodeRoles,
        round: DueRound,
        used: &UseOfNetwork,
    ) -> Result<RoundOutcome, SdkError> {
        // The grants of the new version name the node it is registered at: a node
        // address that cannot be named stops the round before it moves anything.
        node_of_address(roles.own())?;
        let Some(mailbox) = self.profile.round_mailbox(&round, self.clock.as_ref())? else {
            return Ok(REGISTRATION_PENDING);
        };
        if self.register(roles.own(), mailbox, used).await?.is_none() {
            return Ok(REGISTRATION_PENDING);
        }
        // This run reads the mailbox at the node that now holds the new version, and every grant
        // of it names that node (ADR 0021 section 2.16.1, item 2).
        self.profile.note_reading_node(round.network(), roles.own());
        self.profile.complete_rotation_round(round)?;
        Ok(RoundOutcome::Completed)
    }

    /// Step 2: the registration of the newest version of `mailbox` on a class U connection of its
    /// own to `address`, a `Replace` at a node that holds the mailbox (rows W5 to W7). The mailbox
    /// as the node holds it, or `None` when it waits for its next attempt. No connection is opened
    /// while it waits, nor for a version the node already accepted at `address`. Another address of
    /// that node is dialled first: no grant names an address that proved nothing yet.
    ///
    /// # Errors
    /// A failure of this device, after which the mailbox waits as after any other;
    /// [`SdkError::OwnDeviceRemoved`]; [`SdkError::NetworkNotInUse`] when the use of the network
    /// ended meanwhile.
    async fn register(
        &self,
        address: &str,
        mailbox: OwnMailbox,
        used: &UseOfNetwork,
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
        let connected = self.connector.connect_own(used.network(), address).await;
        self.profile.check_use(used)?;
        let Ok(mut node) = connected else {
            retry.failed_with_no_send(network, RotationRetryCause::NoAnswer, clock);
            return Ok(None);
        };
        let registered = retry
            .register(
                &mut node,
                address,
                &self.profile.mailboxes_in(used),
                clock,
                network,
                RegisterKind::Replace,
            )
            .await?;
        Ok(match registered {
            RotationRegisterOutcome::Registered(mailbox) => Some(mailbox),
            RotationRegisterOutcome::Retrying | RotationRegisterOutcome::Waiting => {
                // A mailbox out of use has no next attempt.
                self.profile.check_use(used)?;
                None
            }
        })
    }
}

#[cfg(test)]
pub(super) mod tests;
