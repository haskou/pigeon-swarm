// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes of a network that this device knows by itself: the addresses of an invitation and the
//! node that a person named when the account joined the network. A client that hears that a node
//! does not serve a network shows these; no node ever writes one.
//!
//! One record per network, `network.nodes.v1.<network id in hex>`: `u8 format (1) || u8 count ||
//! count times (u8 length || multiaddr bytes)`, 1 to [`MAX_NODES_PER_NETWORK`] addresses, the
//! newest first and none twice; a node may have several. The addresses are canonical node
//! addresses, as in `node.address.v1`. A damaged record is an error for a reader, never "no node", and the next write replaces it.

use pigeon_core::record::{RecordReader, RecordWriter};
use pigeon_crypto::hex;
use pigeon_proto::{identity_records::NetworkId as ProtoNetworkId, invitation::Invitation};
use pigeon_store::database::Transaction;

use super::{Profile, StoredNode};
use crate::error::SdkError;

/// The network id in lower-case hex follows.
const NAME_PREFIX: &str = "network.nodes.v1.";

const FORMAT: u8 = 1;

/// The most addresses kept for one network, the cap of the peer cache (ADR 0026, row HV1).
const MAX_NODES_PER_NETWORK: usize = 8;

fn record_name(network: &ProtoNetworkId) -> String {
    format!("{NAME_PREFIX}{}", hex::encode(network.as_bytes()))
}

fn encode(nodes: &[StoredNode]) -> Result<Vec<u8>, SdkError> {
    let mut record = RecordWriter::new(FORMAT);
    record.put_u8(u8::try_from(nodes.len()).map_err(|_| SdkError::NodeAddressMalformed)?);
    for node in nodes {
        record
            .put_prefixed_u8(node.address().as_ref())
            .map_err(|_| SdkError::NodeAddressMalformed)?;
    }
    Ok(record.finish())
}

fn decode(record: &[u8]) -> Option<Vec<StoredNode>> {
    let mut reader = RecordReader::open(record, FORMAT).ok()?;
    let count = usize::from(reader.u8().ok()?);
    if !(1..=MAX_NODES_PER_NETWORK).contains(&count) {
        return None;
    }
    let mut nodes: Vec<StoredNode> = Vec::with_capacity(count);
    for _ in 0..count {
        let node = StoredNode::from_bytes(reader.prefixed_u8().ok()?)?;
        if nodes.contains(&node) {
            return None;
        }
        nodes.push(node);
    }
    reader.finish().ok()?;
    Some(nodes)
}

/// `newer` in front of `kept`, no address twice, without the oldest above the cap.
fn merged(newer: Vec<StoredNode>, kept: Vec<StoredNode>) -> Vec<StoredNode> {
    let mut nodes: Vec<StoredNode> = Vec::with_capacity(MAX_NODES_PER_NETWORK);
    for node in newer.into_iter().chain(kept) {
        if nodes.len() < MAX_NODES_PER_NETWORK && !nodes.contains(&node) {
            nodes.push(node);
        }
    }
    nodes
}

/// Keeps `newer` as the newest nodes of `network`, inside `transaction`.
fn keep_in(
    transaction: &Transaction<'_>,
    network: &ProtoNetworkId,
    newer: Vec<StoredNode>,
) -> Result<(), SdkError> {
    if newer.is_empty() {
        return Ok(());
    }
    let name = record_name(network);
    let stored = transaction.get(&name)?;
    let kept = stored.as_ref().and_then(|record| decode(record));
    let record = encode(&merged(newer, kept.unwrap_or_default()))?;
    match stored {
        Some(stored) => transaction.replace_if(&name, &stored, &record)?,
        None => transaction.put_if_absent(&name, &record)?,
    };
    Ok(())
}

impl Profile {
    /// The nodes of `network` that this device knows by itself, the newest first.
    ///
    /// # Errors
    /// [`SdkError::NodeAddressMalformed`] for a record that is not exactly what this module
    /// writes; [`SdkError::Store`].
    pub(crate) fn nodes_of_network(
        &self,
        network: &ProtoNetworkId,
    ) -> Result<Vec<StoredNode>, SdkError> {
        self.database
            .get(&record_name(network))?
            .map_or(Ok(Vec::new()), |record| {
                decode(&record).ok_or(SdkError::NodeAddressMalformed)
            })
    }

    /// Keeps `node`, which a person named as a node of `network`, and whose id is that of the node
    /// of the account, or which proved it.
    ///
    /// # Errors
    /// [`SdkError::Store`]: the kept ones stay as they were.
    pub(crate) fn keep_node_of_network(
        &self,
        network: &ProtoNetworkId,
        node: StoredNode,
    ) -> Result<(), SdkError> {
        self.transact(|transaction| keep_in(transaction, network, vec![node]))
    }
}

/// Keeps the nodes of `invitation` as nodes of `network`, inside `transaction`.
pub(super) fn keep_invited_in(
    transaction: &Transaction<'_>,
    network: &ProtoNetworkId,
    invitation: &Invitation,
) -> Result<(), SdkError> {
    let nodes = invitation
        .entries()
        .iter()
        .map(|entry| StoredNode::from_bytes(entry.as_ref()).ok_or(SdkError::NodeAddressMalformed))
        .collect::<Result<_, _>>()?;
    keep_in(transaction, network, nodes)
}

#[cfg(test)]
mod tests;
