// SPDX-License-Identifier: AGPL-3.0-only
//! The reply ports over the SDK's node connectors: the connection the one
//! reply is put on, and the directory read of the account's `DeviceList`.
//!
//! The permit of the reply put is minted here, in [`SdkReplyNode::put`]: the
//! [`PreActivationPermit`] of the accepted provisioning the reply answers (ADR
//! 0025 section 2.8.4). The ports of the crate take no permit, so this is the
//! one place that makes it.

use std::time::Duration;

use pigeon_crypto::{
    clock::{Timer, timeout},
    identity_records::fetched::FetchedAnswers,
};
use pigeon_new_device::{
    DeviceListSource, LinkingError as PortError, ReplyConnector, ReplyNode, TransportError,
};

use super::{
    super::draft::SdkDraft,
    provisioning::{RegisteredGrants, initiator_grant},
    registrar::SdkRegistrar,
};
use pigeon_crypto::account::AccountId;
use pigeon_directory::{RotationSource, fetch_every_answer};

use crate::{
    directory::DirectoryClient,
    linking::{AcceptedProvisioning, PreActivationPermit},
    port::{DirectoryConnector, NetworkEntry, NodeConnector, OutboundNode},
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
        // No list names this device yet: the reply goes through the public network, to the
        // mailbox the initiator has there (`initiator_grant`).
        self.connector
            .connect_outbound(NetworkEntry::public(), address)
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

impl<D: DirectoryConnector> SdkDirectory<'_, D> {
    /// The bytes of the `DeviceList` of the account of `provisioning` at the
    /// node at `address`, within `limit`. The new device has no profile anchor
    /// before its activation, so the list leaves the served list by the exit of
    /// the new device, never as an observed own list. Only a list served for
    /// another account than the provisioning's is refused here; nothing else is
    /// filtered, so a list that forks another one reaches the decision.
    async fn served_list(
        &self,
        provisioning: &AcceptedProvisioning,
        address: &str,
        limit: Duration,
    ) -> Result<Vec<u8>, PortError> {
        let account_id = *provisioning.account_id_crypto().as_bytes();
        let attempt = async {
            let entry = NetworkEntry::public();
            let node = self.directory.connect_directory(entry, address).await?;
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

/// The nodes of one rotation of the R3 fetch, asked in order by
/// `pigeon_directory::fetch_every_answer`.
struct Rotation<'a, D> {
    source: &'a SdkDirectory<'a, D>,
    provisioning: &'a AcceptedProvisioning,
    addresses: &'a [String],
    limit: Duration,
}

impl<D: DirectoryConnector> RotationSource for Rotation<'_, D> {
    type Error = PortError;

    fn node_count(&self) -> usize {
        self.addresses.len()
    }

    async fn fetch_device_list(
        &mut self,
        node: usize,
        _account_id: &AccountId,
    ) -> Result<Vec<u8>, PortError> {
        let address = self
            .addresses
            .get(node)
            .ok_or(PortError::DeviceListUnavailable)?;
        self.source
            .served_list(self.provisioning, address, self.limit)
            .await
    }
}

impl<D: DirectoryConnector> DeviceListSource<AcceptedProvisioning> for SdkDirectory<'_, D> {
    async fn fetch_every_answer(
        &self,
        provisioning: &AcceptedProvisioning,
        addresses: &[String],
        limit: Duration,
        stop: &(dyn Fn() -> bool + Sync),
    ) -> Result<FetchedAnswers, PortError> {
        let mut rotation = Rotation {
            source: self,
            provisioning,
            addresses,
            limit,
        };
        fetch_every_answer(&mut rotation, provisioning.account_id_crypto(), stop)
            .await
            .map_err(|_| PortError::DeviceListUnavailable)
    }
}
