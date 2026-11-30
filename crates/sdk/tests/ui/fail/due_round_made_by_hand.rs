// SPDX-License-Identifier: AGPL-3.0-only
//! A `DueRound` cannot be built with a struct expression from the SDK: its fields are private to
//! `pigeon_core::rotation::rounds`, so only `due` makes one, and a round completes only through a
//! handle the rules gave out.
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
