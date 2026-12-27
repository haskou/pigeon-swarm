// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the private networks (ADR 0003 section 3): `--private-network`,
//! `--private-listen`, `--private-peer`, `--private-max-mailboxes` and
//! `--private-max-incoming-connections`, validated together at start-up.
//!
//! [`Config::private_networks`] is the one list of the private networks of the
//! node. No flag takes a key: the `pnet` key of a network comes only from its
//! sealed file in the data directory (ADR 0031 section 5.8).
//!
//! `--max-incoming-connections` stays the total of the whole node. Each private
//! network takes a fixed share of it, its own dials included, and the public
//! instance keeps the rest, which is never under half. The shares of the stored
//! bytes are in [`super::stored_shares`].

use std::collections::HashSet;
use std::num::NonZeroU64;

use clap::{Arg, ArgAction, ArgGroup, ArgMatches, value_parser};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_crypto::node_keys::NodeInstance;
use pigeon_platform::key_files::{InvalidNodeInstanceName, NodeInstanceName};
use pigeon_proto::identity_records::{MAX_NETWORK_ID_BYTES, NetworkId};

use super::{
    Config, PeerAddr,
    builder::{ExtractError, option, repeated, required},
    id, network_id, parse_peer_addr,
};
use crate::{
    connection_gate::{GateConfig, ListedSources, PrefixLengthError},
    listen_address::is_plain_tcp_listen,
    private_network::{AddressRefusal, check_tcp_address},
};

/// Most `--private-peer` addresses of one network.
pub const MAX_PRIVATE_PEERS: usize = 8;

/// Why the flags of the private networks do not make a list. The text names the
/// flag, never a value that was given.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PrivateNetworksError {
    /// The id of a network is not 1 to 255 bytes in lowercase hexadecimal.
    #[error(
        "{flag} must name a network as 1 to {MAX_NETWORK_ID_BYTES} bytes written as lowercase hexadecimal"
    )]
    BadNetworkId {
        /// The flag that is refused.
        flag: &'static str,
    },
    /// `--private-network` names the public network, which every node serves.
    #[error("--private-network names the public network, which is not a private one")]
    PublicNetwork,
    /// Two `--private-network` name the same network.
    #[error("--private-network names a network twice")]
    DuplicateNetwork,
    /// The value has no `=` between the network and what is set for it.
    #[error("{flag} must be <network id>={value}")]
    NoValue {
        /// The flag that is refused.
        flag: &'static str,
        /// What stands after the `=`.
        value: &'static str,
    },
    /// A value names a network that `--private-network` does not list.
    #[error("{flag} names a network that no --private-network lists")]
    UnknownNetwork {
        /// The flag that is refused.
        flag: &'static str,
    },
    /// A listen address is not an IP address with a TCP port.
    #[error("--private-listen must be /ip4/<address>/tcp/<port> or /ip6/<address>/tcp/<port>")]
    BadListen,
    /// A network has two listen addresses: it has one listener.
    #[error("--private-listen names a network twice")]
    DuplicateListen,
    /// A peer address is malformed or does not end in the peer id.
    #[error("--private-peer must be an address that ends in /p2p/<peer-id>")]
    BadPeer,
    /// The gate of a private network would deny the dial.
    #[error("--private-peer has an address that a private network never dials")]
    RefusedPeer(#[source] AddressRefusal),
    /// One peer is listed twice for a network.
    #[error("--private-peer names a peer of a network twice")]
    DuplicatePeer,
    /// A network lists more than [`MAX_PRIVATE_PEERS`] peers.
    #[error("--private-peer must be given at most {MAX_PRIVATE_PEERS} times for one network")]
    TooManyPeers,
    /// The most mailboxes of a network is not a number above zero.
    #[error("--private-max-mailboxes must be <network id>=<a number above zero>")]
    BadMailboxes,
    /// A network has two mailbox quotas.
    #[error("--private-max-mailboxes names a network twice")]
    DuplicateMailboxes,
    /// The dials of a network would leave it no slot for an incoming connection.
    #[error(
        "--private-max-incoming-connections must be above the number of --private-peer of every \
         network ({peers}): each peer takes one of the connections"
    )]
    NoRoomForPeers {
        /// The most peers that one network lists.
        peers: usize,
    },
    /// The public instance would keep less than half of the total.
    #[error(
        "--private-max-incoming-connections must be at most {largest} with {networks} \
         --private-network: the public instance keeps at least half of --max-incoming-connections"
    )]
    PublicShare {
        /// The largest share of one network that is valid.
        largest: u32,
        /// The number of private networks.
        networks: usize,
    },
    /// The name of the instance is not a file name.
    #[error("a private network has no valid file name")]
    InstanceName(#[from] InvalidNodeInstanceName),
}

/// One private network of the node, as the flags describe it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateNetwork {
    id: NetworkId,
    instance_name: NodeInstanceName,
    listen: Multiaddr,
    peers: Vec<PeerAddr>,
    max_mailboxes: Option<NonZeroU64>,
}

impl PrivateNetwork {
    /// The network `id` with the default listen address and no peer.
    fn new(id: NetworkId) -> Result<Self, InvalidNodeInstanceName> {
        Ok(Self {
            instance_name: NodeInstanceName::new(&NodeInstance::Private(id.clone()).locator())?,
            id,
            listen: Multiaddr::from(std::net::Ipv4Addr::UNSPECIFIED).with(Protocol::Tcp(0)),
            peers: Vec::new(),
            max_mailboxes: None,
        })
    }

    /// The id of the network.
    #[must_use]
    pub const fn id(&self) -> &NetworkId {
        &self.id
    }

    /// The name of its instance in file names: the SHA-256 of the id in
    /// lowercase hexadecimal, never `public`.
    #[must_use]
    pub const fn instance_name(&self) -> &NodeInstanceName {
        &self.instance_name
    }

    /// The one address the instance listens on; port 0 takes a port of
    /// `--port-range-start` to `--port-range-end`.
    #[must_use]
    pub const fn listen(&self) -> &Multiaddr {
        &self.listen
    }

    /// The peers the instance dials, at most [`MAX_PRIVATE_PEERS`].
    #[must_use]
    pub fn peers(&self) -> &[PeerAddr] {
        &self.peers
    }

    /// The addresses of its peers, which hold handshake slots of its listener.
    pub(super) fn listed_sources(&self) -> ListedSources {
        ListedSources::from_addresses(self.peers.iter().map(|peer| &peer.addr))
    }

    /// The most mailboxes of the network. `None` takes no mailbox: there is no
    /// default.
    #[must_use]
    pub const fn max_mailboxes(&self) -> Option<NonZeroU64> {
        self.max_mailboxes
    }
}

/// The raw flags; [`Config::private_networks`] validates them.
#[derive(Clone, Debug)]
pub struct PrivateNetworkArgs {
    /// A private network this node runs, as the lowercase hexadecimal of its id
    /// (repeatable, or comma-separated in the env var).
    pub private_networks: Vec<String>,

    /// The listen address of a private network, as `<network id>=<address>`.
    pub private_listen: Vec<String>,

    /// A peer that a private network dials, as `<network id>=<address>`, at most
    /// [`MAX_PRIVATE_PEERS`] for each network.
    pub private_peers: Vec<String>,

    /// The most mailboxes of a private network, as `<network id>=<number>`. A
    /// network without it takes no mailbox.
    pub private_max_mailboxes: Vec<String>,

    /// The connections of each private network, taken from
    /// `--max-incoming-connections`, its own dials included.
    pub private_max_incoming_connections: u32,
}

const NETWORK: &str = "--private-network";
const LISTEN: &str = "--private-listen";
const PEER: &str = "--private-peer";
const MAX_MAILBOXES: &str = "--private-max-mailboxes";

/// What stands after the `=` of `--private-listen` and `--private-peer`.
const ADDRESS: &str = "<address>";

impl PrivateNetworkArgs {
    /// The group of these flags in the definition of the program.
    pub(super) fn group() -> ArgGroup {
        ArgGroup::new("PrivateNetworkArgs").multiple(true).args([
            id::PRIVATE_NETWORKS,
            id::PRIVATE_LISTEN,
            id::PRIVATE_PEERS,
            id::PRIVATE_MAX_MAILBOXES,
            id::PRIVATE_MAX_INCOMING_CONNECTIONS,
        ])
    }

    /// The arguments of these flags, in the order of the help.
    pub(super) fn arguments() -> [Arg; 5] {
        [
            option(
                id::PRIVATE_NETWORKS,
                "private-network",
                "PRIVATE_NETWORKS",
                "PIGEON_PRIVATE_NETWORKS",
                "A private network this node runs, as the lowercase hexadecimal of its id (1 to \
                 255 bytes; repeatable, or comma-separated in the env var). It runs only when \
                 the data directory holds its sealed `pnet` key file; without the file the node \
                 warns and serves the rest",
            )
            .action(ArgAction::Append)
            .value_delimiter(',')
            .value_parser(value_parser!(String)),
            option(
                id::PRIVATE_LISTEN,
                "private-listen",
                "PRIVATE_LISTEN",
                "PIGEON_PRIVATE_LISTEN",
                "The one listen address of a private network, as `<network id>=/ip4/<address>/tcp/\
                 <port>` or with `/ip6` (repeatable, or comma-separated in the env var). Port 0 \
                 takes a port of `--port-range-start` to `--port-range-end`. Without it the \
                 network listens on `/ip4/0.0.0.0/tcp/0`",
            )
            .action(ArgAction::Append)
            .value_delimiter(',')
            .value_parser(value_parser!(String)),
            option(
                id::PRIVATE_PEERS,
                "private-peer",
                "PRIVATE_PEERS",
                "PIGEON_PRIVATE_PEERS",
                "A peer that a private network dials, as `<network id>=/ip4/<address>/tcp/<port>/\
                 p2p/<peer-id>` or with `/ip6` (repeatable, or comma-separated in the env var). \
                 Two handshake slots of the network are kept for its IP address. At most 8 for \
                 each network",
            )
            .action(ArgAction::Append)
            .value_delimiter(',')
            .value_parser(value_parser!(String)),
            option(
                id::PRIVATE_MAX_MAILBOXES,
                "private-max-mailboxes",
                "PRIVATE_MAX_MAILBOXES",
                "PIGEON_PRIVATE_MAX_MAILBOXES",
                "The most mailboxes of a private network, as `<network id>=<number>` (repeatable, \
                 or comma-separated in the env var). A mailbox there always needs an admission \
                 token. No default: without it the network takes no mailbox. Each mailbox must \
                 get at least 1 MiB of the 1/8 of `--max-total-bytes` that the network has",
            )
            .action(ArgAction::Append)
            .value_delimiter(',')
            .value_parser(value_parser!(String)),
            option(
                id::PRIVATE_MAX_INCOMING_CONNECTIONS,
                "private-max-incoming-connections",
                "PRIVATE_MAX_INCOMING_CONNECTIONS",
                "PIGEON_PRIVATE_MAX_INCOMING_CONNECTIONS",
                "Connections of each private network, taken from `--max-incoming-connections`. Each \
                 `--private-peer` of the network takes one of them. The public instance must keep \
                 at least half of the total",
            )
            .value_parser(value_parser!(u32))
            .default_value("16"),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            private_networks: repeated::<String>(matches, id::PRIVATE_NETWORKS)?,
            private_listen: repeated::<String>(matches, id::PRIVATE_LISTEN)?,
            private_peers: repeated::<String>(matches, id::PRIVATE_PEERS)?,
            private_max_mailboxes: repeated::<String>(matches, id::PRIVATE_MAX_MAILBOXES)?,
            private_max_incoming_connections: required::<u32>(
                matches,
                id::PRIVATE_MAX_INCOMING_CONNECTIONS,
            )?,
        })
    }

    /// The networks these flags describe, in the order of `--private-network`.
    fn networks(&self) -> Result<Vec<PrivateNetwork>, PrivateNetworksError> {
        let mut networks: Vec<PrivateNetwork> = Vec::new();
        for text in &self.private_networks {
            let id = parse_id(NETWORK, text)?;
            if id.is_public() {
                return Err(PrivateNetworksError::PublicNetwork);
            }
            if networks.iter().any(|network| network.id == id) {
                return Err(PrivateNetworksError::DuplicateNetwork);
            }
            networks.push(PrivateNetwork::new(id)?);
        }
        let mut listening = HashSet::new();
        for text in &self.private_listen {
            let (index, address) = of_network(LISTEN, ADDRESS, text, &networks)?;
            if !listening.insert(index) {
                return Err(PrivateNetworksError::DuplicateListen);
            }
            networks[index].listen = parse_listen(address)?;
        }
        for text in &self.private_peers {
            let (index, address) = of_network(PEER, ADDRESS, text, &networks)?;
            let peers = &mut networks[index].peers;
            let peer = parse_peer(address)?;
            if peers.iter().any(|known| known.peer_id == peer.peer_id) {
                return Err(PrivateNetworksError::DuplicatePeer);
            }
            if peers.len() == MAX_PRIVATE_PEERS {
                return Err(PrivateNetworksError::TooManyPeers);
            }
            peers.push(peer);
        }
        for text in &self.private_max_mailboxes {
            let (index, count) = of_network(MAX_MAILBOXES, "<number>", text, &networks)?;
            let count = count
                .parse()
                .map_err(|_| PrivateNetworksError::BadMailboxes)?;
            if networks[index].max_mailboxes.replace(count).is_some() {
                return Err(PrivateNetworksError::DuplicateMailboxes);
            }
        }
        Ok(networks)
    }

    /// How many private networks the flags list.
    pub(super) const fn count(&self) -> usize {
        self.private_networks.len()
    }

    /// The connections that all the private networks take from the total.
    fn connections(&self) -> u32 {
        u32::try_from(self.count())
            .unwrap_or(u32::MAX)
            .saturating_mul(self.private_max_incoming_connections)
    }
}

/// The network id that `text`, a value of `flag`, writes.
fn parse_id(flag: &'static str, text: &str) -> Result<NetworkId, PrivateNetworksError> {
    network_id::from_hex(text).ok_or(PrivateNetworksError::BadNetworkId { flag })
}

/// The index of the network in `networks` and the rest of `text`, a value
/// `<network id>=<value>` of `flag`.
fn of_network<'text>(
    flag: &'static str,
    value: &'static str,
    text: &'text str,
    networks: &[PrivateNetwork],
) -> Result<(usize, &'text str), PrivateNetworksError> {
    let (id, rest) = text
        .split_once('=')
        .ok_or(PrivateNetworksError::NoValue { flag, value })?;
    let id = parse_id(flag, id)?;
    let index = networks
        .iter()
        .position(|network| network.id == id)
        .ok_or(PrivateNetworksError::UnknownNetwork { flag })?;
    Ok((index, rest))
}

/// A listen address: an IP address and a TCP port, 0 for a port of the range.
fn parse_listen(text: &str) -> Result<Multiaddr, PrivateNetworksError> {
    let address: Multiaddr = text.parse().map_err(|_| PrivateNetworksError::BadListen)?;
    if is_plain_tcp_listen(&address) {
        Ok(address)
    } else {
        Err(PrivateNetworksError::BadListen)
    }
}

/// A peer address that the gate of a private network lets the node dial.
fn parse_peer(text: &str) -> Result<PeerAddr, PrivateNetworksError> {
    let peer = parse_peer_addr(text).map_err(|_| PrivateNetworksError::BadPeer)?;
    check_tcp_address(&peer.addr, Some(peer.peer_id)).map_err(PrivateNetworksError::RefusedPeer)?;
    Ok(peer)
}

impl Config {
    /// The private networks of the node, validated with the share of the
    /// connections that they take.
    ///
    /// # Errors
    /// [`PrivateNetworksError`] naming the flag that cannot work;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn private_networks(&self) -> Result<Vec<PrivateNetwork>, PrivateNetworksError> {
        let networks = self.private.networks()?;
        let Some(peers) = networks.iter().map(|network| network.peers.len()).max() else {
            return Ok(networks);
        };
        let each = self.private.private_max_incoming_connections;
        if usize::try_from(each).is_ok_and(|connections| connections <= peers) {
            return Err(PrivateNetworksError::NoRoomForPeers { peers });
        }
        let half = self.max_incoming_connections / 2;
        if self.private.connections() > half {
            return Err(PrivateNetworksError::PublicShare {
                largest: half / u32::try_from(networks.len()).unwrap_or(u32::MAX),
                networks: networks.len(),
            });
        }
        Ok(networks)
    }

    /// The private network that `--network` of a command names.
    ///
    /// # Errors
    /// [`PrivateNetworksError::UnknownNetwork`] when `--private-network` does not list it;
    /// the errors of [`Self::private_networks`].
    pub fn commanded_network(
        &self,
        id: &NetworkId,
    ) -> Result<PrivateNetwork, PrivateNetworksError> {
        self.private_networks()?
            .into_iter()
            .find(|network| network.id == *id)
            .ok_or(PrivateNetworksError::UnknownNetwork { flag: "--network" })
    }

    /// The established incoming connections of the public instance: the total
    /// of the node less the share of the private networks.
    #[must_use]
    pub fn public_incoming_connections(&self) -> u32 {
        self.max_incoming_connections
            .saturating_sub(self.private.connections())
    }

    /// The limits of the connection gate of `network`. Each of its peers takes
    /// one connection of the share for the dial of this node, so the gate admits
    /// the rest as incoming connections and keeps no place for them. Their addresses
    /// do hold handshake slots.
    ///
    /// # Errors
    /// [`PrefixLengthError`] when a prefix length is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn private_gate_config(
        &self,
        network: &PrivateNetwork,
    ) -> Result<GateConfig, PrefixLengthError> {
        let dials = u32::try_from(network.peers.len()).unwrap_or(u32::MAX);
        let incoming = self
            .private
            .private_max_incoming_connections
            .saturating_sub(dials);
        Ok(GateConfig {
            limits: self.node_gate_limits()?.within(incoming),
            configured_peers: HashSet::<PeerId>::new(),
            listed_sources: network.listed_sources(),
            max_waiting_quic: self.waiting_quic_cap(),
        })
    }
}

#[cfg(test)]
mod tests;
