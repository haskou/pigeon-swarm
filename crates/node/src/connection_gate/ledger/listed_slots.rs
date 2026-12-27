// SPDX-License-Identifier: AGPL-3.0-only
//! The handshake slots that listed addresses hold: how many each of them has in use. They
//! are no part of the open slots nor of the shares of a source prefix, so nobody else can
//! use them up (ADR 0021 section 2.0).

use std::{collections::HashMap, net::IpAddr};

use libp2p::Multiaddr;

use crate::connection_gate::listed_sources::{HANDSHAKE_SLOTS_PER_LISTED_ADDRESS, ListedSources};

/// The slots of every listed address. `held` has no zero entry and only listed addresses,
/// so it is never longer than the list.
pub(super) struct ListedSlots {
    sources: ListedSources,
    held: HashMap<IpAddr, u32>,
}

impl ListedSlots {
    pub(super) fn new(sources: ListedSources) -> Self {
        Self {
            sources,
            held: HashMap::new(),
        }
    }

    /// Takes a slot of the address that `remote` comes from. `None`, and nothing is taken,
    /// when the address is not listed or has all its slots in use.
    pub(super) fn take(&mut self, remote: &Multiaddr) -> Option<IpAddr> {
        let address = self.sources.listed(remote)?;
        let held = self.held.get(&address).copied().unwrap_or(0);
        if held >= HANDSHAKE_SLOTS_PER_LISTED_ADDRESS {
            return None;
        }
        self.held.insert(address, held + 1);
        Some(address)
    }

    /// Gives back one slot that [`Self::take`] gave to `address`.
    pub(super) fn give_back(&mut self, address: IpAddr) {
        match self.held.get(&address).copied() {
            Some(held) if held > 1 => {
                self.held.insert(address, held - 1);
            }
            Some(_) | None => {
                self.held.remove(&address);
            }
        }
    }

    /// The slots in use, over all listed addresses.
    pub(super) fn in_use(&self) -> usize {
        self.held
            .values()
            .map(|held| usize::try_from(*held).unwrap_or(usize::MAX))
            .sum()
    }

    /// The slots that are kept, in use or not.
    pub(super) fn reserve(&self) -> u32 {
        self.sources.reserve()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_slots_are_empty_only_when_every_address_gave_all_of_its_own_back() {
        let one: Multiaddr = "/ip4/203.0.113.7/tcp/1".parse().unwrap();
        let mut slots = ListedSlots::new(ListedSources::from_addresses([&one]));
        assert!(slots.is_empty());
        let address = slots.take(&one).unwrap();
        assert_eq!(slots.take(&one), Some(address));
        assert_eq!((slots.take(&one), slots.in_use()), (None, 2));
        slots.give_back(address);
        assert_eq!((slots.is_empty(), slots.in_use()), (false, 1));
        slots.give_back(address);
        assert_eq!((slots.is_empty(), slots.in_use()), (true, 0));
    }
}
