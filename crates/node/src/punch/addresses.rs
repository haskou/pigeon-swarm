// SPDX-License-Identifier: AGPL-3.0-only
//! Which addresses two nodes may name to each other for a hole punch (networks design
//! section 4.3.5). A peer chooses what this node dials, so all addresses of one message are
//! judged together: one that is refused refuses the whole message. An honest node judges the
//! addresses that it names by [`check_address`] too, so of the rules here it loses only by
//! those about the networks of the other node.

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_net::dial_filter::{DialPolicy, DialRefused, check_dial};

use crate::connection_gate::PrefixLengths;

/// The most addresses of one IP version in one message, so at most four in all.
pub const MOST_OF_AN_IP_VERSION: usize = 2;

/// The least port that is dialed. A router maps a high port to a high one, and the services of
/// a host that an attacker would aim at stand below.
const LEAST_PORT: u16 = 1024;

/// What counts as one network of this node: an IPv4 `/24` or an IPv6 `/48`.
const NETWORK: PrefixLengths = lengths(24, 48);
/// One host.
const HOST: PrefixLengths = lengths(32, 128);

const fn lengths(ipv4_bits: u8, ipv6_bits: u8) -> PrefixLengths {
    match PrefixLengths::new(ipv4_bits, ipv6_bits) {
        Ok(lengths) => lengths,
        Err(_) => panic!("a prefix length is out of range"),
    }
}

/// Why the addresses of a message are refused. No text names an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AddressRefusal {
    /// The message names no address.
    #[error("no address")]
    None,
    /// The message names more than [`MOST_OF_AN_IP_VERSION`] of one.
    #[error("too many addresses of one IP version")]
    TooManyOfAFamily,
    /// The address is not TCP at one IP address, alone or with the peer id of its node.
    #[error("not a TCP address of the peer")]
    Form,
    /// The port is below 1024.
    #[error("the port is reserved")]
    Port,
    /// The dial filter refuses the address.
    #[error("the dial filter refuses the address")]
    Filter(#[source] DialRefused),
    /// The address is in a network of this node.
    #[error("the address is in a network of this node")]
    OwnNetwork,
    /// The address is a public IPv6 one, and this node does not know its own IPv6 network.
    #[error("this node does not know its own IPv6 network")]
    UnknownNetwork,
    /// The first message of the same relayed connection did not name the address.
    #[error("an address that the first try did not name")]
    NotOfTheFirstTry,
}

/// The parts of a TCP address at one IP address.
pub(super) struct TcpAddress {
    port: u16,
    peer: Option<PeerId>,
}

impl TcpAddress {
    /// The parts of `address`, `None` when it has another form.
    pub(super) fn read(address: &Multiaddr) -> Option<Self> {
        let mut parts = address.iter();
        let (Protocol::Ip4(_) | Protocol::Ip6(_)) = parts.next()? else {
            return None;
        };
        let Protocol::Tcp(port) = parts.next()? else {
            return None;
        };
        let peer = match parts.next() {
            None => None,
            Some(Protocol::P2p(peer)) => Some(peer),
            Some(_) => return None,
        };
        parts.next().is_none().then_some(Self { port, peer })
    }
}

/// Judges one address of the node `owner`, sent or received: its form, its port and the
/// dial filter under `policy`.
///
/// # Errors
/// The first [`AddressRefusal`] in that order.
pub fn check_address(
    address: &Multiaddr,
    owner: PeerId,
    policy: DialPolicy,
) -> Result<(), AddressRefusal> {
    let parts = TcpAddress::read(address)
        .filter(|parts| parts.peer.is_none_or(|peer| peer == owner))
        .ok_or(AddressRefusal::Form)?;
    if parts.port < LEAST_PORT {
        return Err(AddressRefusal::Port);
    }
    check_dial(address, policy).map_err(AddressRefusal::Filter)
}

/// Whether one more address of the IP version of `address` fits beside `named`.
pub(super) fn has_room(named: &[Multiaddr], address: &Multiaddr) -> bool {
    let is_ipv4 = |address: &Multiaddr| matches!(address.iter().next(), Some(Protocol::Ip4(_)));
    let version = is_ipv4(address);
    let of_it = named.iter().filter(|other| is_ipv4(other) == version);
    of_it.count() < MOST_OF_AN_IP_VERSION
}

/// Whether `address` is an IPv6 address that the dial filter lets every node dial.
pub(super) fn is_public_ipv6(address: &Multiaddr) -> bool {
    matches!(address.iter().next(), Some(Protocol::Ip6(_)))
        && check_dial(address, DialPolicy::Public).is_ok()
}

/// Whether `address` is in a network of this node, which is at `own`. Behind its router this
/// node is inside the firewall, where a peer must not send it. An address that only a node
/// with internal networks dials is refused when it is one of its own: there, all nodes may
/// share one network.
fn is_in_own_network(address: &Multiaddr, own: &[Multiaddr]) -> bool {
    let lengths = if check_dial(address, DialPolicy::Public).is_ok() {
        NETWORK
    } else {
        HOST
    };
    let network = lengths.of_multiaddr(address);
    own.iter().any(|own| lengths.of_multiaddr(own) == network)
}

/// Judges all the addresses that `peer` named in one message. `own` holds the addresses at
/// which this node listens, was seen or is named.
///
/// # Errors
/// The [`AddressRefusal`] of the first rule that one address breaks.
pub fn check_named(
    named: &[Multiaddr],
    peer: PeerId,
    policy: DialPolicy,
    own: &[Multiaddr],
) -> Result<(), AddressRefusal> {
    if named.is_empty() {
        return Err(AddressRefusal::None);
    }
    for (before, address) in named.iter().enumerate() {
        check_address(address, peer, policy)?;
        if !has_room(&named[..before], address) {
            return Err(AddressRefusal::TooManyOfAFamily);
        }
        if is_in_own_network(address, own) {
            return Err(AddressRefusal::OwnNetwork);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
