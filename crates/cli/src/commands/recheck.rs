// SPDX-License-Identifier: AGPL-3.0-only
//! What a long-running command drives while its profile is open: the re-check
//! of the own device list (ADR 0027 open point O1, residual R2) and the
//! rotation of the own mailbox after an own-device revocation (spec section
//! 4.5.7, "When the rotation runs": at the open and while the app stays open).
//! `receive` is the only such command; a later one calls [`while_unlocked`] the
//! same way. Split from `messaging` to keep that file under the size limit.

use std::{future::Future, pin::pin};

use pigeon_sdk::{
    Libp2pConnector, Messenger, NetworkId, NetworkNodes, NodeRoles, RecheckSettings,
    messenger::{ROTATION_TICK, RotationGrantDelivery},
};

use super::{CommandError, network};
use crate::args::ReceiveArgs;

/// Runs `work` and, for as long as it runs, the re-check of the own device list
/// and the rotation of the profile of `messenger` over the network and the nodes
/// of `args`: only that network, because the profile stores no node addresses
/// of another one and the command knows none. Both are timed on the clock of the
/// profile and stop when `work` ends, whatever its outcome: they live exactly
/// as long as the command.
///
/// The rotation of the rounds due at the open runs to its end before `work`
/// starts ([`rotate_at_open`]): a round makes the new write key of the mailbox
/// first, and the inbox that `work` opens registers the mailbox as it reads it
/// then, so the two never interleave on one mailbox. Then, from one
/// [`ROTATION_TICK`] on, the rotation runs every tick beside `work`
/// ([`rotate_while_open`]). With no
/// usable node in `args` the rotation runs nothing, and `work` reports the
/// nodes.
///
/// # Errors
/// [`CommandError::InvalidNetwork`] for a network id the SDK refuses, before
/// `work` starts; otherwise the result of `work`.
pub(super) async fn while_unlocked<T>(
    messenger: &Messenger<'_, Libp2pConnector>,
    args: &ReceiveArgs,
    work: impl Future<Output = Result<T, CommandError>>,
) -> Result<T, CommandError> {
    let network = network(&args.network.0)?;
    let networks = vec![NetworkNodes::new(network.clone(), args.node.clone())];
    let recheck = messenger
        .own_list_recheck(networks, RecheckSettings::default())
        .await;
    let roles = NodeRoles::choose(&args.node).ok();
    rotate_at_open(messenger, &network, roles.as_ref()).await;
    let (work_ended, recheck_may_stop) = tokio::sync::oneshot::channel::<()>();
    let (work_ended_too, rotation_may_stop) = tokio::sync::oneshot::channel::<()>();
    let work = async {
        let output = work.await;
        // Each receiver completes when its sender is dropped.
        drop(work_ended);
        drop(work_ended_too);
        output
    };
    let recheck_stop = async {
        let _ = recheck_may_stop.await;
    };
    let rotation_stop = async {
        let _ = rotation_may_stop.await;
    };
    let rotation = rotate_while_open(messenger, &network, roles.as_ref(), rotation_stop);
    let (output, (), ()) = tokio::join!(work, recheck.run(recheck_stop), rotation);
    output
}

/// One run of the rotation rounds of the mailbox in `network` that are due at
/// the open, over `roles`, nodes of that network; nothing without them. What
/// the nodes did stays in the profile (a round they did not finish stays due);
/// a failure of the run is logged and never stops the command.
async fn rotate_at_open(
    messenger: &Messenger<'_, Libp2pConnector>,
    network: &NetworkId,
    roles: Option<&NodeRoles>,
) {
    let Some(roles) = roles else {
        return;
    };
    let queue = RotationGrantDelivery::new(messenger, roles);
    if let Err(error) = messenger.run_due_rotations(network, roles, &queue).await {
        tracing::warn!(%error, "the rotation run at the open failed");
    }
}

/// The rotation of the mailbox in `network` while the profile stays open, over
/// `roles`, until `stop` completes; nothing without roles. It starts one
/// [`ROTATION_TICK`] after the open: [`rotate_at_open`] already ran, and a
/// second run at once would meet the inbox that `work` opens beside it.
async fn rotate_while_open(
    messenger: &Messenger<'_, Libp2pConnector>,
    network: &NetworkId,
    roles: Option<&NodeRoles>,
    stop: impl Future<Output = ()>,
) {
    let Some(roles) = roles else {
        return;
    };
    let mut stop = pin!(stop);
    tokio::select! {
        () = &mut stop => return,
        () = tokio::time::sleep(ROTATION_TICK) => {}
    }
    let queue = RotationGrantDelivery::new(messenger, roles);
    messenger
        .run_rotations_while_unlocked(network, roles, &queue, ROTATION_TICK, stop)
        .await;
}
