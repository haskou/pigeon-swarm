// SPDX-License-Identifier: AGPL-3.0-only
//! The store cannot build a `DueRound`: the fields are private to `pigeon_core::rotation::rounds`,
//! so a handle exists only for a round that a `due` call sealed.
use std::collections::BTreeMap;

use pigeon_core::rotation::rounds::DueRound;
use pigeon_proto::identity_records::NetworkId;

fn probe(network: NetworkId) -> DueRound {
    DueRound {
        network,
        keys: BTreeMap::new(),
        rotated_version: None,
    }
}

fn main() {}
