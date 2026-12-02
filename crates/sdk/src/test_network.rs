// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the unit tests of the SDK turn a network name into a
//! [`NetworkId`]: a test names a network by its bytes (`b"public"`) and takes
//! the id from [`network`], so no test module keeps its own copy of the
//! conversion.

use pigeon_proto::identity_records::NetworkId;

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
