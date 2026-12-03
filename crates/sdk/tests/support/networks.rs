// SPDX-License-Identifier: AGPL-3.0-only
//! The network ids the integration tests make the same way, from a network name. One copy for every
//! test binary of `pigeon-sdk` and of `pigeon-libp2p-client`, which includes this file by path.

use pigeon_proto::identity_records::NetworkId;

/// The name of the one network the integration tests serve and join.
pub const PUBLIC_NETWORK: &[u8] = b"public";

/// The id of the network `public` ([`PUBLIC_NETWORK`]), as the SDK names it.
pub fn network() -> pigeon_sdk::NetworkId {
    named_network(PUBLIC_NETWORK)
}

/// The id of the network `public` as the lower crates name it, for a record built below the SDK.
pub fn lower_network() -> NetworkId {
    lower_named_network(PUBLIC_NETWORK)
}

/// The id of the network called `name`, for a test with several networks, as the SDK names it.
pub fn named_network(name: &[u8]) -> pigeon_sdk::NetworkId {
    pigeon_sdk::NetworkId::new(name.to_vec()).unwrap()
}

/// The id of the network called `name` as the lower crates name it.
pub fn lower_named_network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}
