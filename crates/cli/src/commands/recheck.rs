// SPDX-License-Identifier: AGPL-3.0-only
//! What a long-running command drives while its profile is open: the re-check
//! of the own device list (ADR 0027 open point O1, residual R2) and the
//! rotation of the own mailbox after an own-device revocation (spec section
//! 4.5.7, "When the rotation runs": at the open and while the app stays open).
//! `receive` is the only such command; a later one calls [`while_unlocked`] the
//! same way. Split from `messaging` to keep that file under the size limit.

use std::future::Future;

use pigeon_sdk::{
    Libp2pConnector, Messenger, NetworkNodes, NodeRoles, RecheckSettings,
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
/// starts, and from one [`ROTATION_TICK`] on every tick beside it
/// ([`Messenger::run_with_rotation`], which holds that order for every SDK
/// client): a round makes the new write key of the mailbox first, and the inbox
/// that `work` opens registers the mailbox as it reads it then, so the two never
/// interleave on one mailbox. With no usable node in `args` the rotation runs
/// nothing, and `work` reports the nodes.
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
    let (work_ended, recheck_may_stop) = tokio::sync::oneshot::channel::<()>();
    let work = async {
        let output = work.await;
        // The receiver completes when its sender is dropped.
        drop(work_ended);
        output
    };
    let recheck_stop = async {
        let _ = recheck_may_stop.await;
    };
    let work_and_recheck = async {
        let (output, ()) = tokio::join!(work, recheck.run(recheck_stop));
        output
    };
    match roles {
        Some(roles) => {
            let queue = RotationGrantDelivery::new(messenger, &roles);
            Box::pin(messenger.run_with_rotation(
                &network,
                &roles,
                &queue,
                ROTATION_TICK,
                work_and_recheck,
            ))
            .await
        }
        None => work_and_recheck.await,
    }
}
