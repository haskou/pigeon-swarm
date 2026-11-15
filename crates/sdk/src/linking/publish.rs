// SPDX-License-Identifier: AGPL-3.0-only
//! Publish first (N0, ADR 0025 section 2.8.3): the new device makes its
//! temporary values, publishes the signed bundle at a node, and only then
//! builds the code that names that node. A refusal makes it try the next node
//! before anything exists to show.

use std::time::{SystemTime, UNIX_EPOCH};

use libp2p::Multiaddr;
use pigeon_crypto::{
    clock::Clock,
    identity_records::linking_bundle::{
        temporary::{TemporaryIdentity, sign_linking_bundle},
        verified::VerifiedLinkingBundle,
    },
};

use super::{LinkingError, connect_to_node};
use crate::{
    error::TransportError,
    linking_code::{LinkingCode, check_node_address},
    port::{LinkingConnector, LinkingNode},
};

/// An invitation that a node holds: the values, the connection that published
/// them, and the code that names the node.
pub(super) struct Published<N> {
    pub(super) identity: TemporaryIdentity,
    pub(super) node: N,
    pub(super) code: LinkingCode,
    /// When the node accepted the bundle, on the local clock. The node's
    /// windows start at its own receipt, a round trip earlier, so the node
    /// forgets the invitation no later than this device does.
    pub(super) at: SystemTime,
}

/// Makes fresh temporary values and publishes their bundle at the first of
/// `candidates` that accepts it, in order (ADR 0025 section 2.8.3, N0).
///
/// A node that is unreachable, proves another peer id, refuses with
/// `QUOTA_EXCEEDED` or `DENIED` (a private-network node, ADR 0025 section 2.14)
/// or still refuses the time after one correction, makes the next candidate
/// run. When none accepts, the error of the last is returned. The same values
/// are offered to each node; only the node that accepted is named in the code.
pub(super) async fn publish_first<C: LinkingConnector>(
    connector: &C,
    candidates: &[String],
    clock: &dyn Clock,
) -> Result<Published<C::Node>, LinkingError> {
    if candidates.is_empty() {
        return Err(LinkingError::NoNodeAddress);
    }
    let identity = TemporaryIdentity::generate(clock)?;
    let mut last_error = LinkingError::NoNodeAddress;
    for address in candidates {
        match publish_at(connector, &identity, address, clock).await {
            Ok((node, code)) => {
                return Ok(Published {
                    identity,
                    node,
                    code,
                    at: clock.now(),
                });
            }
            Err(error) if refusal_of_one_node(&error) => last_error = error,
            Err(error) => return Err(error),
        }
    }
    Err(last_error)
}

/// Whether another node could still work after `error`. A clock that cannot
/// stamp a bundle fails the same way everywhere.
const fn refusal_of_one_node(error: &LinkingError) -> bool {
    matches!(
        error,
        LinkingError::Transport(_) | LinkingError::PeerIdMismatch | LinkingError::Code(_)
    )
}

/// Publishes at one node and returns the connection and the code.
async fn publish_at<C: LinkingConnector>(
    connector: &C,
    identity: &TemporaryIdentity,
    address: &str,
    clock: &dyn Clock,
) -> Result<(C::Node, LinkingCode), LinkingError> {
    // Checked before anything is sent: no bundle is published for an address
    // that cannot go into its code.
    check_node_address(address)?;
    let multiaddr: Multiaddr = address
        .parse()
        .map_err(|_| TransportError::InvalidAddress)?;
    let mut node = connect_to_node(connector, &multiaddr).await?;
    let bundle = publish_with_one_correction(&mut node, identity, clock).await?;
    let code = identity.with_nonce(|nonce| {
        LinkingCode::new(
            address,
            &identity.temporary_id(),
            bundle.fingerprint(),
            *nonce,
        )
    })?;
    Ok((node, code))
}

/// Signs and publishes; when the node refuses the time, signs again with the
/// node's time and publishes once more (ADR 0025 section 2.5, "`TimestampRefused`").
async fn publish_with_one_correction<N: LinkingNode>(
    node: &mut N,
    identity: &TemporaryIdentity,
    clock: &dyn Clock,
) -> Result<VerifiedLinkingBundle, LinkingError> {
    let bundle = sign_linking_bundle(identity, now_ms(clock)?)?;
    match node.publish_linking_bundle(&bundle).await {
        Ok(()) => Ok(bundle),
        Err(TransportError::TimestampRefused { node_time_ms }) => {
            let corrected = sign_linking_bundle(identity, node_time_ms)?;
            node.publish_linking_bundle(&corrected).await?;
            Ok(corrected)
        }
        Err(error) => Err(error.into()),
    }
}

/// The clock's time in milliseconds since the Unix epoch.
pub(super) fn now_ms(clock: &dyn Clock) -> Result<u64, LinkingError> {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since_epoch| u64::try_from(since_epoch.as_millis()).ok())
        .ok_or(LinkingError::ClockUnusable)
}
