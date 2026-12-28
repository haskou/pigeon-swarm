// SPDX-License-Identifier: AGPL-3.0-only
//! The connector that a client dials every node with. Each call names the network of its
//! connection; the version floors (ADR 0012 section 10.2, row V10) are the newest version of each
//! protocol.

use pigeon_sdk::{
    NetworkId,
    error::TransportError,
    node_address::{ThirdPartyAddresses, TypedNodes},
    port::{
        AccessList, AccessSigner, DirectoryConnector, LinkingConnector, NetworkEntry, NodeConnector,
    },
    protocol_floor::WireProtocol,
};

use crate::{
    directory_node::Libp2pDirectoryNode,
    libp2p_node::{ClassN, ClassU, Libp2pNode},
    offer::{NotifyFloors, directory_offer},
    resolve::{Admission, DialRule},
    transport::{self, Access},
};

/// Opens libp2p connections to nodes, each in the network that the call names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Libp2pConnector {
    rule: DialRule,
}

impl Libp2pConnector {
    /// The connector of a person who typed `typed` and chose `setting` for the addresses that
    /// other people wrote.
    #[must_use]
    pub fn new(typed: TypedNodes, setting: ThirdPartyAddresses) -> Self {
        Self {
            rule: DialRule::new(typed, setting),
        }
    }
}

/// A mailbox connection of any class to `address`, judged under `admission`, in the network of
/// `access`.
async fn open<Class>(
    address: &str,
    admission: Admission,
    access: Access<'_>,
) -> Result<Libp2pNode<Class>, TransportError> {
    let (floor, notify) = (WireProtocol::Mailbox.newest(), NotifyFloors::newest());
    Libp2pNode::connect_with_floors(address, floor, notify, admission, access).await
}

impl NodeConnector for Libp2pConnector {
    type Own = Libp2pNode<ClassU>;
    type Outbound = Libp2pNode<ClassN>;

    async fn connect_own(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> Result<Libp2pNode<ClassU>, TransportError> {
        let access = Access::unlinked(network)?;
        open(address, self.rule.admission(address), access).await
    }

    async fn connect_outbound(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> Result<Libp2pNode<ClassN>, TransportError> {
        let access = Access::named(entry);
        open(address, self.rule.admission(address), access).await
    }
}

impl LinkingConnector for Libp2pConnector {
    type Node = Libp2pNode<ClassN>;

    async fn connect_linking(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> Result<Libp2pNode<ClassN>, TransportError> {
        let access = Access::unlinked(network)?;
        open(address, self.rule.linking_code_admission(address), access).await
    }
}

impl DirectoryConnector for Libp2pConnector {
    type Node = Libp2pDirectoryNode;

    async fn connect_directory(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> Result<Libp2pDirectoryNode, TransportError> {
        let (floor, admission) = (
            WireProtocol::Directory.newest(),
            self.rule.admission(address),
        );
        let access = Access::named(entry);
        Libp2pDirectoryNode::connect_with_floor(address, floor, admission, access).await
    }

    async fn networks_of_account(
        &self,
        signer: AccessSigner<'_>,
        address: &str,
    ) -> Result<AccessList, TransportError> {
        let offer =
            directory_offer(WireProtocol::Directory.newest()).map_err(TransportError::connect)?;
        transport::networks_of_account(address, offer, self.rule.admission(address), signer).await
    }
}
