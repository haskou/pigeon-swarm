// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes a person typed on this device, and the client setting for the addresses that other
//! people wrote (threat model section 2.1, "name lookup"): an address that is not one of the typed
//! nodes was written by someone else (a contact card, an invitation, a linking code, a device
//! record) and is judged by the dial filter before anything is dialled. The types hold no I/O;
//! the adapter that resolves and dials applies them.

use std::sync::Arc;

use multiaddr::Multiaddr;

use crate::linking_code::{canonical_address, check_node_address};

/// The addresses of the nodes that the person typed, each as the full address with the node id.
///
/// An address is typed only when it equals one of these as a parsed multiaddr, `/p2p` id
/// included: the same host with another node id, another host or another spelling of the name is
/// not typed. The list is given when a connector is built, so a node typed later is refused until
/// the connector is rebuilt (fail closed). The default is the empty list: nothing is typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TypedNodes {
    addresses: Arc<[Multiaddr]>,
}

impl TypedNodes {
    /// The typed nodes of `typed`, each a multiaddr in text. A text that does not parse is not
    /// kept: it names no node, and the dial of it is refused as an address that is not typed.
    pub fn new<'a>(typed: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            addresses: typed
                .into_iter()
                .filter_map(|text| text.parse::<Multiaddr>().ok())
                .collect(),
        }
    }

    /// Whether `address` is one of the typed nodes: equal as a parsed multiaddr, `/p2p` id
    /// included. A text that does not parse is not typed.
    #[must_use]
    pub fn holds(&self, address: &str) -> bool {
        address
            .parse::<Multiaddr>()
            .is_ok_and(|parsed| self.addresses.contains(&parsed))
    }

    /// The first typed address when the person typed one node and `address` names that node:
    /// every typed address ends in the `/p2p` id that `address` ends in. Only the ids are
    /// compared, so `address` may be another spelling. `None` when the typed addresses hold two
    /// ids: the person may give the nodes different roles, which are not known here. A typed
    /// address with no such id counts as another node.
    #[must_use]
    pub fn only_node_named_by(&self, address: &str) -> Option<&Multiaddr> {
        let (_, named) = check_node_address(address).ok()?;
        self.addresses
            .iter()
            .all(|typed| canonical_address(typed.as_ref()).is_some_and(|(_, id)| id == named))
            .then(|| self.addresses.first())
            .flatten()
    }
}

/// The client setting for the addresses that someone else wrote: which ranges a dial of them may
/// reach. The addresses the person typed are not affected (see [`TypedNodes`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a closed two-value setting: a third value changes the rule, so every match must list the values"
)]
pub enum ThirdPartyAddresses {
    /// Only addresses that another machine on the public network can reach.
    #[default]
    PublicOnly,
    /// Also the private ranges of RFC 1918, ULA and CGNAT, for a network that is private by
    /// construction. Loopback and the address class stay refused.
    AdmitInternal,
}

#[cfg(test)]
mod tests;
