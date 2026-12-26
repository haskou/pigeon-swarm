// SPDX-License-Identifier: AGPL-3.0-only
//! What the client hands to the account library as a composition root: the
//! connector that dials a node, the clock, and the fixed values of a first
//! publication. The only file that names the transport adapter.

use std::sync::{Arc, PoisonError, RwLock};

use pigeon_libp2p_client::{Libp2pConnector, Libp2pNodeProbe};
use pigeon_platform::clock::{Clock, SystemClock};
use pigeon_sdk::{
    MAX_ONE_TIME_PREKEYS_PER_PUBLISH, NetworkId, PublishRequest,
    error::TransportError,
    node_address::{ThirdPartyAddresses, TypedNodes},
    port::{DirectoryConnector, LinkingConnector, NetworkEntry, NodeConnector},
};

/// The connector the client dials every node with.
///
/// The node of the account is typed by the person after the account is open (the unlock comes
/// first and asks for the node next), while the library holds its connector from the moment it
/// opens the account. So the connector is one cell that every clone shares: [`Connector::type_node`]
/// rebuilds the connector inside it from the node the person typed, and every dial after it judges
/// an address by that node. Until a node is typed nothing is typed, and every address passes the
/// dial filter as one that someone else wrote. The setting for those addresses is the default
/// (`PublicOnly`): the client has no setting for it.
#[derive(Clone)]
pub(super) struct Connector {
    dialling: Arc<RwLock<Libp2pConnector>>,
}

impl Connector {
    /// A connector that has no typed node.
    pub(super) fn new() -> Self {
        Self {
            dialling: Arc::new(RwLock::new(Self::typed(None))),
        }
    }

    /// From now on `node`, the full address the person typed, is the one typed node: it keeps
    /// loopback and the local network, and a node typed before it is no longer typed.
    pub(super) fn type_node(&self, node: &str) {
        *self
            .dialling
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Self::typed(Some(node));
    }

    /// The connector of the typed node `node`, or of none.
    fn typed(node: Option<&str>) -> Libp2pConnector {
        Libp2pConnector::new(TypedNodes::new(node), ThirdPartyAddresses::PublicOnly)
    }

    /// The connector that holds the node typed last.
    fn current(&self) -> Libp2pConnector {
        self.dialling
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl NodeConnector for Connector {
    type Own = <Libp2pConnector as NodeConnector>::Own;
    type Outbound = <Libp2pConnector as NodeConnector>::Outbound;

    async fn connect_own(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> Result<Self::Own, TransportError> {
        self.current().connect_own(network, address).await
    }

    async fn connect_outbound(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> Result<Self::Outbound, TransportError> {
        self.current().connect_outbound(entry, address).await
    }
}

impl LinkingConnector for Connector {
    type Node = <Libp2pConnector as LinkingConnector>::Node;

    async fn connect_linking(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> Result<Self::Node, TransportError> {
        self.current().connect_linking(network, address).await
    }
}

impl DirectoryConnector for Connector {
    type Node = <Libp2pConnector as DirectoryConnector>::Node;

    async fn connect_directory(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> Result<Self::Node, TransportError> {
        self.current().connect_directory(entry, address).await
    }
}

/// The probe that learns the id of a node typed as a name and a port: it dials the
/// endpoint with no id, reads the id the handshake proves, and closes. It holds
/// no state, so a node that is reached with it is not typed for any later dial.
pub(super) fn probe() -> Libp2pNodeProbe {
    Libp2pNodeProbe::default()
}

/// The clock of the system.
pub(super) fn clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock)
}

/// The id of the public network, the one network the client joins.
const PUBLIC_NETWORK: &[u8] = b"public";

/// The public network, or `None` when the library refuses its id.
pub(super) fn public_network() -> Option<NetworkId> {
    NetworkId::new(PUBLIC_NETWORK.to_vec()).ok()
}

/// The request of the first publication of an account on `node_address`: the
/// public network, and one full batch of one-time prekeys.
pub(super) fn publish_request(node_address: &str) -> PublishRequest {
    PublishRequest {
        node_address: node_address.to_owned(),
        networks: vec![PUBLIC_NETWORK.to_vec()],
        one_time_prekeys: MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str =
        "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
    const OTHER_NODE: &str =
        "/ip4/127.0.0.2/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

    #[test]
    fn a_new_connector_has_no_typed_node() {
        assert_eq!(Connector::new().current(), Connector::typed(None));
    }

    #[test]
    fn a_node_typed_after_a_clone_was_made_is_typed_for_the_clone() {
        let held_by_the_library = Connector::new();
        let held_by_the_worker = held_by_the_library.clone();

        held_by_the_worker.type_node(NODE);

        assert_eq!(held_by_the_library.current(), Connector::typed(Some(NODE)));
        assert_ne!(held_by_the_library.current(), Connector::typed(None));
    }

    #[test]
    fn the_node_typed_last_is_the_only_typed_node() {
        let connector = Connector::new();
        connector.type_node(NODE);

        connector.type_node(OTHER_NODE);

        assert_eq!(connector.current(), Connector::typed(Some(OTHER_NODE)));
        assert_ne!(connector.current(), Connector::typed(Some(NODE)));
    }
}
