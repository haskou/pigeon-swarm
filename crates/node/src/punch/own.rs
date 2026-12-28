// SPDX-License-Identifier: AGPL-3.0-only
//! The addresses at which this node says that it can be reached (networks design section
//! 4.3.5): those that its operator named, the public ones that it listens on, and the one
//! at which most of the nodes that it chose to dial see it. Strangers have no say in it, so
//! none can make this node name a third party. Nothing is stored: a report ends with its
//! connection.

use std::collections::{BTreeSet, HashMap, HashSet};

use libp2p::{Multiaddr, PeerId, core::ConnectedPoint, multiaddr::Protocol, swarm::ConnectionId};
use pigeon_net::dial_filter::DialPolicy;

use super::{
    PunchRules,
    addresses::{AddressRefusal, TcpAddress, check_address, has_room, is_public_ipv6},
};
use crate::{
    connection_gate::{ConnectionPath, OpenedBy, SourcePrefix},
    peer_cache::GROUP_LENGTHS,
};

/// An open connection whose peer may say at which address it sees this node.
struct Reporter {
    /// The network of the peer. All peers of one have one vote.
    network: SourcePrefix,
    proven: bool,
    /// What it said last, and its place among all reports.
    seen: Option<(u64, Multiaddr)>,
}

/// What this node knows about its own addresses.
pub struct OwnAddresses {
    local: PeerId,
    rules: PunchRules,
    listening: BTreeSet<Multiaddr>,
    reporters: HashMap<ConnectionId, Reporter>,
    reports: u64,
}

impl OwnAddresses {
    /// The node `local`, which listens nowhere yet.
    #[must_use]
    pub fn new(local: PeerId, rules: PunchRules) -> Self {
        Self {
            local,
            rules,
            listening: BTreeSet::new(),
            reporters: HashMap::new(),
            reports: 0,
        }
    }

    /// The node listens on `address` now. The address of a reservation is one of the relay.
    pub fn listens(&mut self, address: &Multiaddr) {
        if ConnectionPath::inbound(address) == ConnectionPath::Direct {
            self.listening.insert(address.clone());
        }
    }

    /// The node listens on `address` no more.
    pub fn stops_listening(&mut self, address: &Multiaddr) {
        self.listening.remove(address);
    }

    /// A connection at `point` is open. Only the peer of a direct TCP connection that this
    /// node chose to open has a say.
    pub fn opened(&mut self, connection: ConnectionId, point: &ConnectedPoint) {
        let OpenedBy::ThisNode { address } = OpenedBy::of(point) else {
            return;
        };
        if TcpAddress::read(address).is_some()
            && let Some(network) = GROUP_LENGTHS.of_multiaddr(address)
        {
            let reporter = Reporter {
                network,
                proven: false,
                seen: None,
            };
            self.reporters.insert(connection, reporter);
        }
    }

    /// The proof of work of the peer verified on `connection`.
    pub fn proven(&mut self, connection: ConnectionId) {
        if let Some(reporter) = self.reporters.get_mut(&connection) {
            reporter.proven = true;
        }
    }

    /// The peer of `connection` says that it sees this node at `address`.
    pub fn reported(&mut self, connection: ConnectionId, address: &Multiaddr) {
        if let Some(reporter) = self.reporters.get_mut(&connection) {
            self.reports += 1;
            reporter.seen = Some((self.reports, address.clone()));
        }
    }

    /// `connection` is gone, and what its peer reported.
    pub fn closed(&mut self, connection: ConnectionId) {
        self.reporters.remove(&connection);
    }

    /// The addresses to name to a peer, at most four and at most two of an IP version. Empty
    /// when this node knows none: it takes no part in a punch then.
    #[must_use]
    pub fn to_name(&self) -> Vec<Multiaddr> {
        let by_the_operator = self
            .rules
            .public_addresses
            .iter()
            .filter(|address| self.may_be_named(address, self.rules.policy));
        // A router at home blocks what comes in over IPv6, so listening there proves nothing.
        // An address inside a home says nothing to a peer outside, whatever this node dials.
        let listened = self.listening.iter().filter(|address| {
            matches!(address.iter().next(), Some(Protocol::Ip4(_)))
                && self.may_be_named(address, DialPolicy::Public)
        });
        let mut named = Vec::new();
        for address in by_the_operator.chain(listened).chain(self.most_reported()) {
            let mut address = address.clone();
            if address.iter().last() == Some(Protocol::P2p(self.local)) {
                address.pop();
            }
            if !named.contains(&address) && has_room(&named, &address) {
                named.push(address);
            }
        }
        named
    }

    /// The good address with the most votes, and of several the one reported last.
    fn most_reported(&self) -> Option<&Multiaddr> {
        let mut votes: HashMap<&Multiaddr, (HashSet<SourcePrefix>, u64)> = HashMap::new();
        for (network, at, address) in self.seen() {
            if self.may_be_named(address, self.rules.policy) {
                let (networks, newest) = votes.entry(address).or_default();
                networks.insert(network);
                *newest = at.max(*newest);
            }
        }
        votes
            .into_iter()
            .max_by_key(|(_, (networks, newest))| (networks.len(), *newest))
            .map(|(address, _)| address)
    }

    /// What the peers that proved themselves said last: their network, the place of the report
    /// and the address.
    fn seen(&self) -> impl Iterator<Item = (SourcePrefix, u64, &Multiaddr)> {
        self.reporters
            .values()
            .filter(|reporter| reporter.proven)
            .filter_map(|reporter| {
                let (at, address) = reporter.seen.as_ref()?;
                Some((reporter.network, *at, address))
            })
    }

    fn may_be_named(&self, address: &Multiaddr, policy: DialPolicy) -> bool {
        check_address(address, self.local, policy).is_ok()
    }

    /// Every address of this node, named or not: a peer may name none in these networks.
    #[must_use]
    pub fn known(&self) -> Vec<Multiaddr> {
        let named = self.rules.public_addresses.iter();
        let seen = self.seen().map(|(_, _, address)| address);
        named.chain(&self.listening).chain(seen).cloned().collect()
    }

    /// Judges the public IPv6 addresses among those that a peer named. This node can dial
    /// over IPv6 without listening there, and it is inside the firewall of its router then. So it
    /// takes such an address only when it listens on a public IPv6 address or its operator
    /// named one, which tell its own network. A report does not count, because the peer that
    /// sent it chose it.
    ///
    /// # Errors
    /// [`AddressRefusal::UnknownNetwork`] when it takes none and there is one.
    pub fn check_ipv6(&self, named: &[Multiaddr]) -> Result<(), AddressRefusal> {
        let mut own = self.rules.public_addresses.iter().chain(&self.listening);
        if named.iter().any(is_public_ipv6) && !own.any(is_public_ipv6) {
            return Err(AddressRefusal::UnknownNetwork);
        }
        Ok(())
    }

    /// How many connections it knows of.
    #[must_use]
    pub fn held(&self) -> usize {
        self.reporters.len()
    }
}

#[cfg(test)]
mod listen_tests;
#[cfg(test)]
mod tests;
