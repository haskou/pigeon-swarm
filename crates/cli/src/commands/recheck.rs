// SPDX-License-Identifier: AGPL-3.0-only
//! The re-check of the own device list that a long-running command drives
//! while its profile is open (ADR 0027 open point O1, residual R2). `receive`
//! is the only such command; a later one calls [`with_own_list_recheck`] the
//! same way. Split from `messaging` to keep that file under the size limit.

use std::future::Future;

use pigeon_sdk::{Libp2pConnector, Messenger, NetworkNodes, RecheckSettings};

use super::{CommandError, network};
use crate::args::ReceiveArgs;

/// Runs `work` and, for as long as it runs, the re-check of the own device list
/// of the profile of `messenger` over the network and the nodes of `args`: only
/// that network, because the profile stores no node addresses of another one
/// and the command knows none. The re-check is timed on the clock of the
/// profile and locks when `work` ends, whatever its outcome: it lives exactly
/// as long as the command.
///
/// # Errors
/// [`CommandError::InvalidNetwork`] for a network id the SDK refuses, before
/// `work` starts; otherwise the result of `work`.
pub(super) async fn with_own_list_recheck<T>(
    messenger: &Messenger<'_, Libp2pConnector>,
    args: &ReceiveArgs,
    work: impl Future<Output = Result<T, CommandError>>,
) -> Result<T, CommandError> {
    let networks = vec![NetworkNodes::new(
        network(&args.network.0)?,
        args.node.clone(),
    )];
    let recheck = messenger
        .own_list_recheck(networks, RecheckSettings::default())
        .await;
    let (work_ended, recheck_may_stop) = tokio::sync::oneshot::channel::<()>();
    let work = async {
        let output = work.await;
        // The receiver completes when the sender is dropped.
        drop(work_ended);
        output
    };
    let stop = async {
        let _ = recheck_may_stop.await;
    };
    let (output, ()) = tokio::join!(work, recheck.run(stop));
    output
}
