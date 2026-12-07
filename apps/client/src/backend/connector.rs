// SPDX-License-Identifier: AGPL-3.0-only
//! What the client hands to the account library as a composition root: the
//! connector that dials a node, the clock, and the fixed values of a first
//! publication. The only file that names the transport adapter.

use std::sync::Arc;

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::{Clock, SystemClock};
use pigeon_sdk::{MAX_ONE_TIME_PREKEYS_PER_PUBLISH, NetworkId, PublishRequest};

/// The connector the client dials every node with.
pub(super) type Connector = Libp2pConnector;

/// A connector. It holds no state: each call of the library opens its own
/// connection.
pub(super) const fn connector() -> Connector {
    Libp2pConnector
}

/// The clock of the system.
pub(super) fn clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock)
}

/// The id of the public network, the one network of this milestone.
const PUBLIC_NETWORK: &[u8] = b"public";

/// The public network, or `None` when the library refuses its id.
pub(super) fn public_network() -> Option<NetworkId> {
    NetworkId::new(PUBLIC_NETWORK.to_vec()).ok()
}

/// The request of the first publication of an account on `node_address`: the
/// public network, and one full batch of one-time prekeys.
pub(super) fn publish_request(node_address: &str) -> PublishRequest {
    PublishRequest {
        node_address: node_address.to_owned(),
        networks: vec![PUBLIC_NETWORK.to_vec()],
        one_time_prekeys: MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
    }
}
