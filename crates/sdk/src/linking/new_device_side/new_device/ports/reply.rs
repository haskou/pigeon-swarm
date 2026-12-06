// SPDX-License-Identifier: AGPL-3.0-only
//! The reply ports over the SDK's node connectors: the connection the one
//! reply is put on, and the directory read of the account's `DeviceList`.
//!
//! The permit of the reply put is minted here, in [`SdkReplyNode::put`]: the
//! [`PreActivationPermit`] of the accepted provisioning the reply answers (ADR
//! 0025 section 2.8.4). The ports of the crate take no permit, so this is the
//! one place that makes it.

use std::time::Duration;

use pigeon_crypto::clock::{Timer, timeout};
use pigeon_new_device::{
    DeviceListSource, LinkingError as PortError, ReplyConnector, ReplyNode, TransportError,
};

use super::{
    super::draft::SdkDraft,
    provisioning::{RegisteredGrants, initiator_grant},
    registrar::SdkRegistrar,
};
use crate::{
    directory::DirectoryClient,
    linking::{AcceptedProvisioning, PreActivationPermit},
    port::{DirectoryConnector, NodeConnector, OutboundNode},
};

/// Opens the class N connection the reply is put on.
pub(in crate::linking::new_device_side::new_device) struct SdkReply<'a, K> {
    connector: &'a K,
}

impl<'a, K: NodeConnector> SdkReply<'a, K> {
    /// The reply connector over `connector`.
    pub(in crate::linking::new_device_side::new_device) const fn new(connector: &'a K) -> Self {
        Self { connector }
    }
}

impl<'c, K: NodeConnector> ReplyConnector<AcceptedProvisioning> for SdkReply<'c, K> {
    type Draft = SdkDraft;
    type Grants = RegisteredGrants;
    type Registrar = SdkRegistrar<'c, K>;
    type ReplyNode = SdkReplyNode<K::Outbound>;

    fn registrar(&self, draft: &SdkDraft, own_node: &str) -> SdkRegistrar<'c, K> {
        SdkRegistrar::new(self.connector, draft.mailboxes(), own_node)
    }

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
pub(in crate::linking::new_device_side::new_device) struct SdkReplyNode<N>(N);

impl<N: OutboundNode> ReplyNode<AcceptedProvisioning> for SdkReplyNode<N> {
    async fn put(
        &mut self,
        provisioning: &AcceptedProvisioning,
        blob: Vec<u8>,
        timestamp_ms: u64,
    ) -> Result<(), PortError> {
        // The caller names no mailbox and no key: the reply goes to the grant
        // the provisioning carries for its initiator, or nowhere.
        let carried = initiator_grant(provisioning).ok_or(PortError::NoGrantForTheInitiator)?;
        // No profile and no observed set exist before the activation: the
        // reply is the one put of the pre-activation permit.
        let permit = PreActivationPermit::for_reply(provisioning);
        self.0
            .put(
                carried.grant().mailbox_id(),
                blob,
                carried.grant().write_key(),
                timestamp_ms,
                permit.into(),
            )
            .await
            .map_err(PortError::Transport)
    }
}

/// Reads the `DeviceList` of the account of a provisioning from a node.
pub(in crate::linking) struct SdkDirectory<'a, D> {
    directory: &'a D,
    /// Bounds each fetch; liveness only (ADR 0004 section 4).
    timer: &'a dyn Timer,
}

impl<'a, D: DirectoryConnector> SdkDirectory<'a, D> {
    /// The source over `directory`, bounding each fetch on `timer`.
    pub(in crate::linking) const fn new(directory: &'a D, timer: &'a dyn Timer) -> Self {
        Self { directory, timer }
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
        let account_id = *provisioning.account_id_crypto().as_bytes();
        let attempt = async {
            let node = self.directory.connect_directory(address).await?;
            DirectoryClient::new(node)
                .fetch_device_list(account_id)
                .await
        };
        let served = timeout(self.timer, limit, attempt)
            .await
            .unwrap_or(Err(TransportError::TimedOut))?;
        served
            .for_new_device(provisioning)
            .map_err(|_| PortError::DeviceListUnavailable)
    }
}
