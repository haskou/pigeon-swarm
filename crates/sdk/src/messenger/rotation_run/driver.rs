// SPDX-License-Identifier: AGPL-3.0-only
//! The drivers of the rotation (spec section 4.5.7, "When the rotation runs": at
//! the open and while the app stays open; row W3): the call at the open, and
//! the calls every tick while the profile stays unlocked.

use std::{future::Future, pin::pin, time::Duration};

use pigeon_platform::error_chain::chain_text;
use pigeon_proto::identity_records::NetworkId;

use super::GrantQueue;
use crate::{
    messenger::Messenger,
    node_roles::NodeRoles,
    port::{DirectoryConnector, NodeConnector},
};

/// How often [`Messenger::run_rotations_while_unlocked`] reads the clock of the
/// profile: the most a due round is late, as for the re-check
/// (`own_recheck::RECHECK_TICK`). Not a protocol value (spec section 4.5.7 sets
/// the deadline, not the tick). A round that is pending is not tried again on
/// every tick: it waits on its own schedule (`RotationPacing`).
pub const ROTATION_TICK: Duration = Duration::from_secs(10);

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// The unlocked time of the profile for the rotation of the mailbox in
    /// `network`, over `roles`, nodes of that network (spec section 4.5.7,
    /// "When the rotation runs": at the open and while the app stays open): runs
    /// [`Messenger::run_due_rotations`] once when it starts, which is the call at
    /// the open, and again every `tick` until `stop` completes (the profile
    /// locks). A run that fails does not end it: the next tick runs again. A
    /// binary passes [`ROTATION_TICK`] and no other call is needed for a round
    /// whose deadline passes while the app is open.
    ///
    /// The call at the open runs beside whatever the caller does, so a caller
    /// that opens the inbox of the same mailbox (which registers the mailbox as
    /// it reads it then) uses [`Messenger::run_with_rotation`], which finishes
    /// that call first.
    ///
    /// A run that `stop` interrupts is dropped where it stands: every step of
    /// a round is stored whole or not at all, so the next open resumes it.
    pub async fn run_rotations_while_unlocked(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        queue: &impl GrantQueue,
        tick: Duration,
        stop: impl Future<Output = ()>,
    ) {
        self.run_rotations_every(network, roles, queue, Duration::ZERO, tick, stop)
            .await;
    }

    /// Runs `work`, the use of the profile that opens its inbox, with the
    /// rotation of the mailbox in `network` over `roles` (see
    /// [`Messenger::run_rotations_while_unlocked`]): the rounds due at the open
    /// run to their end **before `work` is first polled**, because a round
    /// makes the new write key of the mailbox first and the inbox that `work`
    /// opens registers the mailbox as it reads it then, so the two never
    /// interleave on one mailbox (spec section 4.5.7; ADR 0021 section 2.3). From
    /// one `tick` on the rotation runs every `tick` beside `work`, and stops
    /// when `work` ends, whatever it returns. A failure of a run is logged and
    /// never stops `work`. Returns what `work` returned.
    pub async fn run_with_rotation<T>(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        queue: &impl GrantQueue,
        tick: Duration,
        work: impl Future<Output = T>,
    ) -> T {
        self.run_due_rotations_logged(network, roles, queue).await;
        let (work_ended, rotation_may_stop) = tokio::sync::oneshot::channel::<()>();
        let work = async {
            let output = work.await;
            // The receiver completes when its sender is dropped.
            drop(work_ended);
            output
        };
        let rotation_stop = async {
            let _ = rotation_may_stop.await;
        };
        let rotation = self.run_rotations_every(network, roles, queue, tick, tick, rotation_stop);
        let (output, ()) = tokio::join!(work, rotation);
        output
    }

    /// The loop of the drivers: waits `first_wait`, runs, waits `tick`, runs,
    /// until `stop` completes.
    async fn run_rotations_every(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        queue: &impl GrantQueue,
        first_wait: Duration,
        tick: Duration,
        stop: impl Future<Output = ()>,
    ) {
        let mut stop = pin!(stop);
        let mut wait = first_wait;
        loop {
            tokio::select! {
                () = &mut stop => break,
                () = async {
                    self.profile.timer().sleep(wait).await;
                    self.run_due_rotations_logged(network, roles, queue).await;
                } => {}
            }
            wait = tick;
        }
    }

    /// One run of [`Messenger::run_due_rotations`]; a failure is logged.
    async fn run_due_rotations_logged(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        queue: &impl GrantQueue,
    ) {
        if let Err(error) = self.run_due_rotations(network, roles, queue).await {
            tracing::warn!(error = %chain_text(&error), "the rotation run failed");
        }
    }
}
