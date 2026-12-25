// SPDX-License-Identifier: AGPL-3.0-only
//! What a long-running command drives while its profile is open: the re-check
//! of the own device list (ADR 0027 open point O1, residual R2) and the
//! rotation of the own mailbox after an own-device revocation (spec section
//! 4.5.7, "When the rotation runs": at the open and while the app stays open),
//! and the status of that rotation on standard error: each change of
//! [`Messenger::rotation_status`] is one line, so a user sees that the devices
//! are still being updated (spec section 3.2.1, row `retrying`).
//! `receive` is the only such command; a later one calls [`while_unlocked`] the
//! same way.

use std::{
    future::Future,
    io::{self, Write},
    pin::pin,
    time::Duration,
};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::error_chain::chain_text;
use pigeon_sdk::{
    Messenger, NetworkId, NetworkNodes, NodeRoles, PendingRotation, RecheckSettings,
    RotationRetryCause, messenger::ROTATION_TICK,
};

use super::{CommandError, network};
use crate::args::ReceiveArgs;

/// How often `receive` looks at the status of the rotation: the status lives
/// in memory and changes only when a run of the rotation ends, so one second is
/// ample and costs one read of a lock. Not a protocol value.
const STATUS_POLL: Duration = Duration::from_secs(1);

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
/// Beside them runs [`report_rotation_status`] over [`Messenger::rotation_status`]
/// on standard error, until `work` ends.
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
    let (work_ended, side_may_stop) = tokio::sync::watch::channel(());
    let work = async {
        let output = work.await;
        // A receiver completes when its sender is dropped.
        drop(work_ended);
        output
    };
    let stopped = |mut may_stop: tokio::sync::watch::Receiver<()>| async move {
        let _ = may_stop.changed().await;
    };
    let mut stderr = io::stderr();
    let work_and_recheck = async {
        let status = report_rotation_status(
            || messenger.rotation_status(),
            &mut stderr,
            STATUS_POLL,
            stopped(side_may_stop.clone()),
        );
        let (output, (), ()) = tokio::join!(work, recheck.run(stopped(side_may_stop)), status);
        output
    };
    match roles {
        Some(roles) => {
            Box::pin(messenger.run_with_rotation(&network, &roles, ROTATION_TICK, work_and_recheck))
                .await
        }
        None => work_and_recheck.await,
    }
}

/// The lines for the change from the status that was shown last (`before`) to
/// `now`, both ascending by network: one line for each rotation that became
/// pending or whose cause or count of failed attempts changed, then one for
/// each network that left the status. An unchanged status gives no line.
fn status_lines(before: &[PendingRotation], now: &[PendingRotation]) -> Vec<String> {
    let pending = now
        .iter()
        .filter(|rotation| !before.contains(rotation))
        .map(pending_line);
    let mut cleared: Vec<&NetworkId> = before
        .iter()
        .map(PendingRotation::network)
        .filter(|network| !now.iter().any(|current| current.network() == *network))
        .collect();
    // One network has an entry for its registration and one for its contacts.
    cleared.dedup();
    pending
        .chain(cleared.into_iter().map(cleared_line))
        .collect()
}

/// `mailbox rotation pending in network <network>: <cause>, failed
/// attempts: <n>; trying again`, or `contacts not told yet of the mailbox in
/// network <network>, failed attempts: <n>; trying again`: the network as the
/// hexadecimal of its id.
fn pending_line(rotation: &PendingRotation) -> String {
    let network = pigeon_sdk::lowercase_hex(rotation.network().as_bytes());
    let attempts = rotation.failed_attempts();
    let cause = match rotation.cause() {
        RotationRetryCause::QuotaExceeded => "the node refused it for lack of quota",
        RotationRetryCause::NoAnswer => "the node did not answer",
        RotationRetryCause::Refused => "the node refused it",
        RotationRetryCause::LocalFailure => "this device could not read or write its data",
        RotationRetryCause::GrantMessages => {
            return format!(
                "contacts not told yet of the mailbox in network {network}, failed attempts: \
                 {attempts}; trying again"
            );
        }
    };
    format!(
        "mailbox rotation pending in network {network}: {cause}, failed attempts: {attempts}; \
         trying again"
    )
}

/// `mailbox rotation no longer pending in network <network>`: the rotation no
/// longer waits, so the status left the list.
fn cleared_line(network: &NetworkId) -> String {
    format!(
        "mailbox rotation no longer pending in network {}",
        pigeon_sdk::lowercase_hex(network.as_bytes())
    )
}

/// Writes to `out` each change of the status that `status` gives, once at the
/// start and then every `every`, and once more when `stop` completes, so a
/// change that came with the last run is shown. A line that cannot be written
/// is logged, never an end of the command.
async fn report_rotation_status(
    mut status: impl FnMut() -> Vec<PendingRotation>,
    out: &mut impl Write,
    every: Duration,
    stop: impl Future<Output = ()>,
) {
    let mut stop = pin!(stop);
    let mut shown: Vec<PendingRotation> = Vec::new();
    loop {
        write_changes(out, &mut shown, status());
        tokio::select! {
            () = &mut stop => break,
            () = tokio::time::sleep(every) => {}
        }
    }
    write_changes(out, &mut shown, status());
}

/// Writes the lines of the change from `shown` to `now`, and keeps `now` as
/// what was shown.
fn write_changes(
    out: &mut impl Write,
    shown: &mut Vec<PendingRotation>,
    now: Vec<PendingRotation>,
) {
    for line in status_lines(shown, &now) {
        if let Err(error) = writeln!(out, "{line}") {
            tracing::warn!(
                error = %chain_text(&error),
                "the rotation status could not be written"
            );
        }
    }
    *shown = now;
}

#[cfg(test)]
#[path = "../../tests/receive_status/mod.rs"]
mod tests;
