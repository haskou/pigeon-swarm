// SPDX-License-Identifier: AGPL-3.0-only
//! A connector that dials with the version floors of one network (ADR 0012 section 10.2, row V10).
//!
//! The ports carry no network, so a client that has several networks keeps one connector per
//! network, each with the floors of its own. [`crate::Libp2pConnector`] is the same connector with
//! the default floors, which are the newest version of each protocol.

use pigeon_sdk::{
    NetworkId,
    error::TransportError,
    port::{DirectoryConnector, NodeConnector},
    protocol_floor::{ProtocolFloors, WireProtocol},
};

use crate::{
    directory_node::Libp2pDirectoryNode,
    libp2p_node::{ClassN, ClassU, Libp2pNode},
};

/// Opens libp2p connections to the nodes of one network, each protocol with the floor that the
/// validated setting holds for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlooredConnector {
    mailbox: u32,
    directory: u32,
}

impl FlooredConnector {
    /// The connector of `network`, with the floors that `floors` holds for it; `None` when the
    /// client has no such network.
    #[must_use]
    pub fn for_network(floors: &ProtocolFloors, network: &NetworkId) -> Option<Self> {
        Some(Self {
            mailbox: floors.floor(network, WireProtocol::Mailbox)?,
            directory: floors.floor(network, WireProtocol::Directory)?,
        })
    }

    /// The floor of the mailbox protocol that this connector applies.
    #[must_use]
    pub const fn mailbox_floor(&self) -> u32 {
        self.mailbox
    }

    /// The floor of the directory protocol that this connector applies.
    #[must_use]
    pub const fn directory_floor(&self) -> u32 {
        self.directory
    }
}

impl NodeConnector for FlooredConnector {
    type Own = Libp2pNode<ClassU>;
    type Outbound = Libp2pNode<ClassN>;

    async fn connect_own(&self, address: &str) -> Result<Libp2pNode<ClassU>, TransportError> {
        Libp2pNode::connect_with_floor(address, self.mailbox).await
    }

    async fn connect_outbound(&self, address: &str) -> Result<Libp2pNode<ClassN>, TransportError> {
        Libp2pNode::connect_with_floor(address, self.mailbox).await
    }
}

impl DirectoryConnector for FlooredConnector {
    type Node = Libp2pDirectoryNode;

    async fn connect_directory(
        &self,
        address: &str,
    ) -> Result<Libp2pDirectoryNode, TransportError> {
        Libp2pDirectoryNode::connect_with_floor(address, self.directory).await
    }
}

#[cfg(test)]
mod tests {
    use pigeon_sdk::protocol_floor::FloorSetting;

    use super::*;

    fn network(name: &[u8]) -> NetworkId {
        NetworkId::new(name.to_vec()).unwrap()
    }

    #[test]
    fn the_connector_of_a_network_takes_the_floors_of_that_network() {
        let public = network(b"public");
        let floors = ProtocolFloors::new(
            std::slice::from_ref(&public),
            [FloorSetting::new(public.clone(), "mailbox", 1)],
        )
        .unwrap();

        let connector = FlooredConnector::for_network(&floors, &public).unwrap();

        assert_eq!(connector.mailbox_floor(), 1);
        assert_eq!(connector.directory_floor(), 0);
    }

    #[test]
    fn each_getter_returns_the_floor_of_its_own_protocol() {
        let connector = FlooredConnector {
            mailbox: 7,
            directory: 9,
        };

        assert_eq!(connector.mailbox_floor(), 7);
        assert_eq!(connector.directory_floor(), 9);
    }

    #[test]
    fn a_network_the_client_does_not_have_has_no_connector() {
        let floors = ProtocolFloors::new(&[network(b"public")], []).unwrap();

        assert_eq!(
            FlooredConnector::for_network(&floors, &network(b"other")),
            None
        );
    }
}
