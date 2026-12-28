// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK turn a network name into a
//! [`NetworkId`]: a test names a network by its bytes (`b"public"`) and takes
//! the id from [`network`], so no test module keeps its own copy of the
//! conversion, and the one place they take a fixed node peer id, the host of the longest node
//! address and the send time of a text from.

use libp2p_identity::PeerId;
use multiaddr::Multiaddr;
use pigeon_proto::identity_records::NetworkId;

use crate::node_address::MAX_NODE_ADDRESS_BYTES;

/// The send time of every test text, in milliseconds since 1970.
pub(crate) const SENT_MS: u64 = 1_700_000_000_000;

/// The id of the network called `name`.
///
/// # Panics
/// When `name` is not a valid network id (empty or over the size limit): a
/// test that names such a network is wrong, not under test.
pub(crate) fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).expect("a network id")
}

/// The id of the network called `name`, as a client names it.
///
/// # Panics
/// As [`network`].
pub(crate) fn sdk_network(name: &[u8]) -> crate::identifiers::NetworkId {
    crate::identifiers::NetworkId::from_proto(network(name))
}

/// The peer id of the test node number `index`: an identity multihash over 32 equal bytes, so two
/// numbers never share one.
///
/// # Panics
/// Never: the bytes are a well-formed multihash.
pub(crate) fn fixed_peer_id(index: u8) -> PeerId {
    let mut bytes = vec![0, 32];
    bytes.extend([index; 32]);
    PeerId::from_bytes(&bytes).expect("a peer id")
}

/// The length of the host whose node address `/dns/<host>/tcp/<port>/p2p/<id>` is exactly as long
/// as a stored node address may be, 255 bytes. The length prefix of the host is a varint, so the
/// binary address does not grow by one byte per character everywhere: the length is searched for.
///
/// # Panics
/// Never: a host of such a length exists, whatever the port and the id.
pub(crate) fn host_length_of_the_longest_address(id: PeerId) -> usize {
    (1..=MAX_NODE_ADDRESS_BYTES)
        .find(|&length| {
            let address: Multiaddr = format!("/dns/{}/tcp/1/p2p/{id}", "a".repeat(length))
                .parse()
                .expect("a node address");
            address.len() == MAX_NODE_ADDRESS_BYTES
        })
        .expect("a host that makes a 255-byte address")
}
