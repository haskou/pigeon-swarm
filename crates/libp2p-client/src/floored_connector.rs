// SPDX-License-Identifier: AGPL-3.0-only
//! A connector that dials with the version floors of one network (ADR 0012 section 10.2, row V10).
//!
//! The ports carry no network, so a client that has several networks keeps one connector per
//! network, each with the floors of its own. [`Libp2pConnector`] is the same connector with the
//! default floors, which are the newest version of each protocol.

use pigeon_sdk::{
    NetworkId,
    error::TransportError,
    node_address::{ThirdPartyAddresses, TypedNodes},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    protocol_floor::{ProtocolFloors, WireProtocol},
};

use crate::{
    directory_node::Libp2pDirectoryNode,
    libp2p_node::{ClassN, ClassU, Libp2pNode},
    offer::NotifyFloors,
    resolve::DialRule,
};

/// The connector of a client that holds no floor setting: [`FlooredConnector`] at the newest
/// version of every protocol.
pub type Libp2pConnector = FlooredConnector;

/// Opens libp2p connections to the nodes of one network, each protocol with the floor that the
/// validated setting holds for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlooredConnector {
    rule: DialRule,
    mailbox: u32,
    directory: u32,
    notify: NotifyFloors,
}

impl FlooredConnector {
    /// The connector of a person who typed `typed` and chose `setting` for the addresses that
    /// other people wrote, at the newest version of every protocol.
    #[must_use]
    pub fn new(typed: TypedNodes, setting: ThirdPartyAddresses) -> Self {
        Self {
            rule: DialRule::new(typed, setting),
            mailbox: WireProtocol::Mailbox.newest(),
            directory: WireProtocol::Directory.newest(),
            notify: NotifyFloors::newest(),
        }
    }

    /// The connector of `network`, with the floors that `floors` holds for it and the `rule` that
    /// judges every address; `None` when the client has no such network.
    #[must_use]
    pub fn for_network(
        floors: &ProtocolFloors,
        network: &NetworkId,
        rule: DialRule,
    ) -> Option<Self> {
        Some(Self {
            rule,
            mailbox: floors.floor(network, WireProtocol::Mailbox)?,
            directory: floors.floor(network, WireProtocol::Directory)?,
            notify: NotifyFloors::new(
                floors.floor(network, WireProtocol::MailboxNotify)?,
                floors.floor(network, WireProtocol::IntroNotify)?,
            ),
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

    /// The floors of the two notify protocols that this connector applies.
    #[must_use]
    pub const fn notify_floors(&self) -> NotifyFloors {
        self.notify
    }
}

impl FlooredConnector {
    /// A connection of any class to `address`, with the floors of this connector and the
    /// admission that its rule gives the address.
    async fn open<Class>(&self, address: &str) -> Result<Libp2pNode<Class>, TransportError> {
        Libp2pNode::connect_with_floors(
            address,
            self.mailbox,
            self.notify,
            self.rule.admission(address),
        )
        .await
    }
}

impl NodeConnector for FlooredConnector {
    type Own = Libp2pNode<ClassU>;
    type Outbound = Libp2pNode<ClassN>;

    async fn connect_own(&self, address: &str) -> Result<Libp2pNode<ClassU>, TransportError> {
        self.open(address).await
    }

    async fn connect_outbound(&self, address: &str) -> Result<Libp2pNode<ClassN>, TransportError> {
        self.open(address).await
    }
}

impl LinkingConnector for FlooredConnector {
    type Node = Libp2pNode<ClassN>;

    async fn connect_linking(&self, address: &str) -> Result<Libp2pNode<ClassN>, TransportError> {
        self.open(address).await
    }
}

impl DirectoryConnector for FlooredConnector {
    type Node = Libp2pDirectoryNode;

    async fn connect_directory(
        &self,
        address: &str,
    ) -> Result<Libp2pDirectoryNode, TransportError> {
        Libp2pDirectoryNode::connect_with_floor(
            address,
            self.directory,
            self.rule.admission(address),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use pigeon_sdk::{
        node_address::{ThirdPartyAddresses, TypedNodes},
        protocol_floor::FloorSetting,
    };

    use super::*;

    fn rule() -> DialRule {
        DialRule::new(TypedNodes::default(), ThirdPartyAddresses::AdmitInternal)
    }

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

        let connector = FlooredConnector::for_network(&floors, &public, rule()).unwrap();

        assert_eq!(connector.mailbox_floor(), 1);
        assert_eq!(connector.directory_floor(), 0);
        assert_eq!(connector.notify_floors(), NotifyFloors::newest());
        assert_eq!(connector.rule, rule());
    }

    #[test]
    fn each_getter_returns_the_floor_of_its_own_protocol() {
        let connector = FlooredConnector {
            rule: rule(),
            mailbox: 7,
            directory: 9,
            notify: NotifyFloors::new(3, 4),
        };

        assert_eq!(connector.mailbox_floor(), 7);
        assert_eq!(connector.directory_floor(), 9);
        assert_eq!(connector.notify_floors(), NotifyFloors::new(3, 4));
    }

    #[test]
    fn a_network_the_client_does_not_have_has_no_connector() {
        let floors = ProtocolFloors::new(&[network(b"public")], []).unwrap();

        assert_eq!(
            FlooredConnector::for_network(&floors, &network(b"other"), rule()),
            None
        );
    }
}
