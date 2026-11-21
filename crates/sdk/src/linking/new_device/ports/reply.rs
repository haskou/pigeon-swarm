// SPDX-License-Identifier: AGPL-3.0-only
//! The reply ports over the SDK's node connectors: the connection the one
//! reply is put on, and the directory read of the account's `DeviceList`.
//!
//! The permit of the reply put is minted here, in [`SdkReplyNode::put`]: the
//! [`PreActivationPermit`] of the accepted provisioning the reply answers (ADR
//! 0025 section 2.8.4). The ports of the crate take no permit, so this is the
//! one place that makes it.

use std::time::Duration;

use pigeon_crypto::mailbox_write_proof::PutSigner;
use pigeon_new_device::{
    DeviceListSource, LinkingError as PortError, ReplyConnector, ReplyNode, TransportError,
};
use pigeon_proto::mailbox_id::MailboxId;

use crate::{
    directory::DirectoryClient,
    linking::{AcceptedProvisioning, PreActivationPermit},
    port::{DirectoryConnector, NodeConnector, OutboundNode},
};

/// Opens the class N connection the reply is put on.
pub(in crate::linking) struct SdkReply<'a, K> {
    connector: &'a K,
}

impl<'a, K: NodeConnector> SdkReply<'a, K> {
    /// The reply connector over `connector`.
    pub(in crate::linking) const fn new(connector: &'a K) -> Self {
        Self { connector }
    }
}

impl<K: NodeConnector> ReplyConnector<AcceptedProvisioning> for SdkReply<'_, K> {
    type ReplyNode = SdkReplyNode<K::Outbound>;

    async fn connect_reply_node(
        &self,
        address: &str,
    ) -> Result<SdkReplyNode<K::Outbound>, TransportError> {
        self.connector
            .connect_outbound(address)
            .await
            .map(SdkReplyNode)
    }
}

/// A class N connection that puts the one reply.
pub(in crate::linking) struct SdkReplyNode<N>(N);

impl<N: OutboundNode> ReplyNode<AcceptedProvisioning> for SdkReplyNode<N> {
    async fn put(
        &mut self,
        provisioning: &AcceptedProvisioning,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
    ) -> Result<(), TransportError> {
        // No profile and no observed set exist before the activation: the
        // reply is the one put of the pre-activation permit.
        let permit = PreActivationPermit::for_reply(provisioning);
        self.0
            .put(mailbox, blob, write_key, timestamp_ms, permit.into())
            .await
    }
}

/// Reads the `DeviceList` of the account of a provisioning from a node.
pub(in crate::linking) struct SdkDirectory<'a, D> {
    directory: &'a D,
}

impl<'a, D: DirectoryConnector> SdkDirectory<'a, D> {
    /// The source over `directory`.
    pub(in crate::linking) const fn new(directory: &'a D) -> Self {
        Self { directory }
    }
}

impl<D: DirectoryConnector> DeviceListSource<AcceptedProvisioning> for SdkDirectory<'_, D> {
    /// The bytes of the `DeviceList` of the account of `provisioning` at the
    /// node at `address`. The new device has no profile anchor before its
    /// activation, so the list leaves the served list by the exit of the new
    /// device, never as an observed own list.
    async fn fetch_device_list(
        &self,
        provisioning: &AcceptedProvisioning,
        address: &str,
        limit: Duration,
    ) -> Result<Vec<u8>, PortError> {
        let account_id = *provisioning.account_id().as_bytes();
        let attempt = async {
            let node = self.directory.connect_directory(address).await?;
            DirectoryClient::new(node)
                .fetch_device_list(account_id)
                .await
        };
        let served = tokio::time::timeout(limit, attempt)
            .await
            .unwrap_or(Err(TransportError::TimedOut))?;
        served
            .for_new_device(provisioning)
            .map_err(|_| PortError::DeviceListUnavailable)
    }
}
