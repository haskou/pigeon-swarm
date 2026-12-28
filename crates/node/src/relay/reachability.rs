// SPDX-License-Identifier: AGPL-3.0-only
//! Whether others can reach this node, from what it knows by itself (networks design section
//! 4.3.5): the address that its operator names, or a public IPv4 address that it listens on.
//! An IPv6 address alone says nothing, because home routers block what comes in.

use std::collections::HashSet;

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_net::dial_filter::{DialPolicy, check_dial};

use crate::connection_gate::ConnectionPath;

/// Whether an address of this node says that others reach it: a public IPv4 address of its
/// own, not one at a relay.
fn is_public_ipv4(address: &Multiaddr) -> bool {
    matches!(address.iter().next(), Some(Protocol::Ip4(_)))
        && ConnectionPath::inbound(address) == ConnectionPath::Direct
        && check_dial(address, DialPolicy::Public).is_ok()
}

/// The addresses that say whether others can reach the node.
#[derive(Debug)]
pub struct Reachability {
    always: bool,
    /// The public IPv4 addresses that the node listens on.
    public: HashSet<Multiaddr>,
}

impl Reachability {
    /// A node that listens nowhere yet. `always` is a node with a named address, or one
    /// whose relay server runs: it needs no relay whatever it listens on.
    #[must_use]
    pub fn new(always: bool) -> Self {
        Self {
            always,
            public: HashSet::new(),
        }
    }

    /// The node listens on `address` now.
    pub fn add(&mut self, address: &Multiaddr) {
        if is_public_ipv4(address) {
            self.public.insert(address.clone());
        }
    }

    /// The node listens on `address` no more.
    pub fn remove(&mut self, address: &Multiaddr) {
        self.public.remove(address);
    }

    /// Whether others can reach the node.
    #[must_use]
    pub fn reachable(&self) -> bool {
        self.always || !self.public.is_empty()
    }
}

#[cfg(test)]
mod tests;
